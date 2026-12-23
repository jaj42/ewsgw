# ewsgw: a lightweight Python Exchange gateway (POP3 + SMTP over EWS)

## Context
davmail (Java, written in the 2000s) currently sits between Exchange (`https://messagerie.aphp.fr/ews/Exchange.asmx`, EWS mode) and the local mail setup: FDM pulls over POP3 and hands mail to dovecot-lda, and outgoing mail is relayed through davmail SMTP. The goal is a small, modern, async Python daemon that does only what is needed:
- POP3 for fetching (no IMAP: the standard library has no IMAP *server*, and writing one is a large job for a feature nobody uses).
- SMTP relay for sending.
- Config in a clean TOML file.
- No TLS for now, but adding it later should be a few lines.
- Room for later additions: an LDAP front end, a read-only CalDAV front end, and other Exchange back ends (Graph, ActiveSync). See "Later (nice to have)".

What I checked: the davmail POP3/SMTP code (`davmail/pop/PopConnection.java`, `davmail/smtp/SmtpConnection.java`, `exchange/ExchangeSession.java` `sendMessage`, `ews/EwsExchangeSession.java`), the user's `davmail.properties`, and exchangelib 5.6.1 (`resources/exchangelib`).

## Decisions
- **Exchange access**: depend on **exchangelib** rather than writing EWS SOAP calls with httpx. exchangelib already handles NTLM/Basic auth, server-version detection, MIME content, CreateItem with SendAndSaveCopy, and move-to-trash. It is synchronous (`requests`), so every backend call runs through `asyncio.to_thread`, behind an async interface. If it ever becomes a bottleneck, only `backend/ews.py` would be swapped for an httpx version.
- **Credentials**: two modes, chosen per account.
  - *passthrough* (davmail behaviour): the POP3 USER/PASS or SMTP AUTH credentials are used for EWS.
  - *stored*: a local login maps to Exchange credentials kept in the config. Passwords can be given as `password`, `password_file` or `password_env`.
- **Login `userid@WPROD`**: given as-is to exchangelib `Credentials`, which accepts UPN and `DOMAIN\user` forms. The auth type is configurable (`auto` | `ntlm` | `basic`); `auto` uses exchangelib's own probing. exchangelib needs the primary SMTP address:
  - use the configured `email` override if there is one;
  - else, if the login looks like a real email address, use it;
  - else call EWS **ResolveNames** on the user id (`Protocol.resolve_names`, `exchangelib/protocol.py:541`). The result is cached for each login.
- **POP3 DELE**: marks the message only; at QUIT (UPDATE state, RFC 1939) the marked messages are **moved to Deleted Items**. RSET clears the marks. This is a deliberate change from davmail, which moves the message at DELE time.
- **Python ≥3.11** (stdlib `tomllib`), managed with **uv**, src layout. Runtime dependencies: `exchangelib`, `aiosmtpd`. Dev dependencies: `pytest`, `pytest-asyncio`, `ruff`, `ty`.
- **Typing**: full type hints throughout, with `ty` as the type checker (configured in `[tool.ty]` in pyproject). `typing.Protocol` defines the backend/front-end contracts, so ty checks that every new backend implements them. exchangelib ships no type stubs; any untyped calls stay inside `backend/ews.py`, behind the typed `MailSession` interface. Add a `py.typed` marker.

## Layout
```
pyproject.toml            # [project.scripts] ewsgw = "ewsgw.cli:main"
config.example.toml
Dockerfile, compose.yaml, .dockerignore
contrib/ewsgw.service     # systemd unit
src/ewsgw/
  cli.py                  # argparse: -c/--config, --check (validate config + test login); logging setup
  config.py               # tomllib -> frozen dataclasses, validation, secret loading
  server.py               # builds backend + front ends, runs listeners, SIGTERM/SIGINT graceful stop
  auth.py                 # CredentialResolver: client login -> ExchangeCredentials (passthrough/stored)
  backend/
    base.py               # Backend / MailSession Protocols, MessageRef, AuthError, BackendError
    ews.py                # exchangelib implementation + session pool
    __init__.py           # registry: {"ews": EwsBackend}; later "graph", "activesync"
  frontend/
    base.py               # Frontend Protocol: async start(), async stop(); shared listener config (host, port, ssl)
    pop3.py               # own asyncio POP3 server
    smtp.py               # aiosmtpd-based SMTP relay
    __init__.py           # registry: {"pop3", "smtp"}; later "ldap", "caldav", maybe "imap"
tests/
```

### Backend abstraction (`backend/base.py`): the protocol-agnostic seam
```python
@dataclass(frozen=True) class MessageRef: uid: str; size: int; handle: object  # handle = backend id
class MailSession(Protocol):
    async def list_inbox(self) -> list[MessageRef]
    async def fetch(self, ref: MessageRef) -> bytes          # raw RFC 5322
    async def mark_read(self, refs) -> None
    async def trash(self, refs) -> None
    async def send(self, mime: bytes, rcpt_to: list[str], save_copy: bool) -> None
class Backend(Protocol):
    async def open(self, creds: ExchangeCredentials) -> MailSession   # raises AuthError
    async def close(self) -> None
```
The front ends only ever use these calls, so a Graph backend later (with httpx and OAuth2; exchangelib also supports OAuth2) is just a new module plus a `backend = "graph"` setting. LDAP would add a `search_people()` method to the backend.

### EWS backend (`backend/ews.py`)
- `Configuration(service_endpoint=url, credentials=Credentials(login, pw), auth_type=...)`, then `Account(primary_smtp_address, config=..., autodiscover=False, access_type=DELEGATE)`.
- **Session pool**: key = (login, sha256(password)), with a TTL (default 30 min). This avoids re-detecting the server version and repeating the NTLM handshake every time FDM polls. An `AuthError` evicts the entry.
- `list_inbox`: `account.inbox.all().only("id", "changekey", "size")`. Paging is handled by exchangelib.
  - **UID**: EWS ItemIds are about 150 characters, but RFC 1939 caps UIDs at 70. So the UID is `sha1(item.id)` in hex (40 characters), and the session maps it back to the ItemId.
- `fetch`: `account.fetch(ids=[...], only_fields=["mime_content"])`, line endings normalized to CRLF.
- `trash`: bulk `account.bulk_move`/`bulk_delete(delete_type=MOVE_TO_DELETED_ITEMS)`. `mark_read`: `bulk_update` of `is_read`.
- `send`: if any RCPT TO address is missing from To/Cc/Bcc, add a `Bcc:` header line to the raw bytes (as davmail does), without re-serializing the message. Then `Message(account=..., folder=account.sent, mime_content=raw).send_and_save()`, or `.send()` if `save_in_sent=false`. Like davmail, `multipart/report` messages get ItemClass `REPORT.IPM.Note.IPNRN`.
- Every exchangelib call is wrapped in `asyncio.to_thread`. exchangelib errors are mapped to `AuthError` (`UnauthorizedError`, `ErrorNonExistentMailbox`) or `BackendError`.

### POP3 front end (`frontend/pop3.py`)
- `asyncio.start_server(handler, host, port, ssl=ssl_ctx)`. The `ssl=` argument is the TLS hook: `None` for now, and later a `tls = { cert, key }` table plus STLS support.
- States AUTHORIZATION → TRANSACTION → UPDATE. Commands: CAPA, USER, PASS (passwords may contain spaces), STAT, LIST [n], UIDL [n], RETR, TOP n m, DELE, RSET, NOOP, QUIT.
- The inbox is listed once, right after PASS, which gives a stable message list for the session as RFC 1939 requires.
- Output uses dot-stuffing and multi-line terminators. TOP sends the headers plus n body lines.
- Options: `mark_read_on_retr` (default false, like `popMarkReadOnRetr`), `idle_timeout`.
- Known limit: the LIST size is the EWS `Size` (approximate), the same as in davmail. FDM accepts this.

### SMTP front end (`frontend/smtp.py`)
- `aiosmtpd.smtp.SMTP` served with `loop.create_server` on the main loop (not `Controller`, which starts its own thread).
- `auth_required=True`, `auth_require_tls=False` (configurable), AUTH PLAIN and LOGIN.
  - The `authenticator` callback resolves credentials and opens a backend session, which is stored on `session.auth_data`.
  - Optional `allow_unauthenticated_from = ["127.0.0.1"]` together with a stored `default_account`, so a local relay (postfix/dovecot submission) can send without AUTH.
- `handle_DATA` calls `mail_session.send(envelope.original_content, envelope.rcpt_tos, save_in_sent)` and replies `250`, or `451 …` on failure.
- TLS hook: aiosmtpd's `tls_context`/`require_starttls`.

### Config (`config.example.toml`)
```toml
[log]
level = "INFO"

[backend]
type = "ews"
url = "https://messagerie.aphp.fr/ews/Exchange.asmx"
auth = "auto"            # auto | ntlm | basic
session_ttl = 1800
timeout = 120
# verify_tls = true / ca_file = "..."   (HTTPS to Exchange; separate from listener TLS)

[pop3]
enabled = true
listen = "127.0.0.1"
port = 1110
mark_read_on_retr = false
delete_action = "trash"  # fixed for now; field reserved for later options

[smtp]
enabled = true
listen = "127.0.0.1"
port = 1025
save_in_sent = true
require_auth = true
# allow_unauthenticated_from = ["127.0.0.1"]; default_account = "me"

[auth]
mode = "passthrough"     # passthrough | stored | both

# [[account]]            # used by stored/both
# name = "me"            # local login for POP3/SMTP clients
# local_password_env = "EWSGW_LOCAL_PW"
# exchange_login = "userid@WPROD"
# exchange_password_file = "~/.config/ewsgw/pw"
# email = "first.last@aphp.fr"   # optional, skips ResolveNames
```

## Implementation order
1. ✅ Project skeleton (uv, ruff, ty), `config.py` with validation, `cli.py` with `--check`.
   - Done. `--check` validates the config and prints a summary with no secrets. The Exchange login test is added in step 5.
   - Config is strict: unknown keys, wrong types and bad values give `ConfigError` with the dotted key path (for example `pop3.port: must be between 1 and 65535`). Exit code 2 on config errors.
   - Secrets in `[[account]]`: `exchange_password` / `_file` / `_env` (required, exactly one) and `local_password` / `_file` / `_env` (optional). They are loaded at start-up, and relative files resolve against the config file's directory. They are held in `Secret`, whose repr hides the value. An account without a local password can only be `smtp.default_account` (relay only).
   - Cross-checks: `stored`/`both` need an account with a local password. `default_account` must exist. `allow_unauthenticated_from` and `require_auth = false` each need `default_account`. At least one front end must be enabled.
   - Additions beyond the original sketch: `pop3.idle_timeout` (600), `smtp.idle_timeout` (300), `smtp.auth_require_tls` (false). The default config path is `$EWSGW_CONFIG`, else `$XDG_CONFIG_HOME/ewsgw/config.toml`. `--log-level` overrides `[log] level`.
   - `auth.mode = "both"` means: try the stored accounts first, then fall back to passthrough (to implement in `auth.py`).
   - `resources/` (third-party sources, personal davmail config) is git-ignored.
2. ✅ `backend/base.py`, plus an in-memory `FakeBackend` in `tests/` for front-end tests.
   - Done. `MailSession` and `Backend` are `runtime_checkable` Protocols. `tests/fake_backend.py` assigns `FakeBackend`/`FakeSession` to the Protocol types, so ty checks that the fake conforms (checked: renaming a method makes ty fail).
   - `AuthError` subclasses `BackendError`, so front ends can catch `BackendError` for "temporary failure" and handle `AuthError` first where it matters.
   - `ExchangeCredentials(login, password: Secret, email=None)` lives in `backend/base.py`; `auth.py` will build it. `Secret` compares without its value, so dataclass equality ignores the password: use `creds.fingerprint()` (sha256 of login + password) as the session-pool key.
   - Additions to the sketch: a `MailSession.email` property (the resolved primary SMTP address, for `--check` and logs), `stable_uid()` (sha1 hex, shared by all back ends) and `MAX_UID_LENGTH = 70`. `MessageRef.handle` is left out of `repr`/equality. `mark_read`/`trash`/`send` take `Sequence`s; an empty sequence is a no-op.
   - Front ends never close sessions (the back end pools them); `Backend.close()` releases everything.
   - `FakeBackend`: mailboxes keyed by login, records `inbox`/`trashed`/`sent`/`is_read`, `fail(op)` makes any operation raise. `backend/__init__.py` re-exports the base names; the `{"ews": …}` registry comes in step 5.
3. ✅ `frontend/pop3.py`, tested against FakeBackend.
   - Done, together with `auth.py` (`CredentialResolver`) and `frontend/base.py` (the `Frontend` Protocol: `name`, `start()`, `stop()`, `addresses`; the last one is for port 0 in tests).
   - `CredentialResolver.resolve(login, password)` returns `ExchangeCredentials` or `None` (refused locally). `stored` compares local passwords with `hmac.compare_digest`. `both`: an account name with the right local password wins, anything else is passed through. Passthrough sets `email` only if the login looks like an address (`x@y.tld`, so `userid@WPROD` does not). `for_account(name)` is for `smtp.default_account`.
   - Per-mailbox lock (RFC 1939 maildrop lock), keyed by the session's primary SMTP address: a second login while one session is in TRANSACTION gets `-ERR [IN-USE]`. The lock is released at QUIT, on disconnect and on timeout.
   - Response codes from RFC 2449/3206: `[AUTH]` for bad credentials (after a 1 s delay, `auth_failure_delay`), `[SYS/TEMP]` for back-end errors, `[IN-USE]`. CAPA lists USER, TOP, UIDL, PIPELINING, RESP-CODES, AUTH-RESP-CODE, IMPLEMENTATION.
   - A failed `list_inbox` after PASS leaves the session in AUTHORIZATION. A failed fetch gives `-ERR` and the session goes on. If `trash` fails at QUIT, the reply is `-ERR` and the messages stay in the inbox. A failed `mark_read` is only logged.
   - Command lines are capped at 1024 octets (`-ERR line too long`, then the connection is closed). Commands are decoded as UTF-8, falling back to Latin-1. PASS is never logged.
   - The last fetched message is cached for the session, so TOP followed by RETR fetches it once.
   - `stop()` closes the listener and cancels open sessions without UPDATE, so nothing is deleted.
   - Tests use `poplib` and raw sockets. Beyond the plan's list they also cover pipelining, state errors, the lock, idle timeout, shutdown, stored accounts and errors after login. They pass on Python 3.11 and 3.12.
4. ✅ `frontend/smtp.py`, tested against FakeBackend.
   - Done. `SmtpServer(cfg, backend, resolver, *, ssl, starttls, hostname, auth_failure_delay)`: one aiosmtpd `SMTP` protocol per connection, served with `loop.create_server`. `ssl` = SMTPS, `starttls` = aiosmtpd `tls_context` (TLS hooks, unused for now). The hostname defaults to `socket.gethostname()`, because aiosmtpd's `getfqdn()` can block on DNS.
   - aiosmtpd's `authenticator` callback is synchronous, so it only passes the parsed `LoginPassword` through. A subclass wraps the built-in `auth_PLAIN`/`auth_LOGIN` and does the async check (`CredentialResolver` + `backend.open`). The session is kept on `session.auth_data` and used for every message of the connection. Replies: `535 5.7.8` for bad credentials (after `auth_failure_delay`), `454 4.7.0` when Exchange is down.
   - aiosmtpd's own `auth_required` is off. `handle_MAIL` enforces the policy instead: an authenticated client sends as itself; otherwise `require_auth = false` or a peer in `allow_unauthenticated_from` sends as `default_account` (IPv4-mapped IPv6 handled); anyone else gets `530 5.7.0`. The default account's session is opened at DATA (the back end pools it).
   - `handle_DATA` passes `envelope.original_content` (CRLF, dot-unstuffed, untouched) and `rcpt_tos` to `send`. Any `BackendError` (including `AuthError`) gives `451 4.3.0`, and the connection goes on.
   - Bcc injection lives in `backend/mime.py` (`add_hidden_recipients`), for the EWS back end to call in step 5. It edits raw bytes: extends an existing (possibly empty or folded) Bcc header, or adds one at the end of the header block, keeping the message's line endings. `FakeSession.send` applies it too, as a real back end would. Not ported from davmail: `Resent-*` header conversion and duplicate-send detection.
   - aiosmtpd closes idle connections (`idle_timeout`) without a `421`. `stop()` aborts open connections. A quiet `Session` subclass avoids aiosmtpd's deprecation warning on every AUTH; `cli.setup_logging` sets aiosmtpd's `mail.log` logger to WARNING unless the level is DEBUG.
5. ✅ `backend/ews.py`: SMTP-address resolution, session pool, list/fetch/trash/send.
   - Done. **Live login test passed (2026-12-23)**: `ewsgw --check` works against the AP-HP server with both `userid@WPROD` and the email address as login. This covers login, address resolution and listing the inbox. **Not yet tested live**: fetch, mark read, trash and send. They need the running server (step 6); see "Live test" in Verification.
   - Registry: `backend/__init__.py` maps `backend.type` to `"module:Class"` and imports lazily (`create_backend(cfg)`), so front ends and their tests never import exchangelib.
   - Login (`_connect`, in a thread): `Configuration` + `Credentials(login, pw)` + auth type (`auto` = exchangelib probing). Address = configured `email`, else the login if it is an address, else the per-login cache, else ResolveNames. Then `Account(..., autodiscover=False, access_type=DELEGATE)` and `account.inbox` as the first real request: it checks the credentials and the mailbox, and caches the inbox folder. A failed login removes exchangelib's process-wide `Protocol` cache entry for those credentials.
   - ResolveNames searches `user` for `user@WPROD` and `DOMAIN\user` (as davmail does); a real address is searched as-is. Only SMTP `Mailbox` results count. Several hits: an address whose local part equals the query wins; otherwise `AuthError` asking for `email`. Found while testing: `Protocol.resolve_names` crashes in exchangelib unless `protocol.version` was read first. The address is cached per login only after a successful login.
   - Possible fallback if ResolveNames is unreliable on AP-HP: davmail's trick (GetFolder root without a mailbox, then ConvertId gives the owner's address). Needs a hand-built EWS call; not done.
   - Pool: key = `creds.fingerprint()`, sliding TTL (`session_ttl`, refreshed on each `open`; `0` disables pooling). Expired entries are swept on `open`. One `asyncio.Lock` per key so concurrent logins with the same credentials log in once; the lock is dropped when the login fails (no lock per wrong password). An `AuthError` from any session call evicts the session. `close()` closes every pooled exchangelib `Protocol`.
   - `list_inbox`: `inbox.all().only("id", "changekey", "size").order_by("datetime_received")`. `MessageRef.handle` is a mutable `(id, changekey)`. `mark_read` stores the new changekeys returned by UpdateItem, so a later `trash` uses current ones.
   - `fetch`: GetItem `mime_content`, all line endings normalized to CRLF. A deleted item gives `BackendError("… no longer exists")`.
   - `trash`: `bulk_delete(delete_type=MOVE_TO_DELETED_ITEMS)` (no folder lookup). `ErrorItemNotFound` (already deleted elsewhere) is ignored; other per-item errors raise.
   - `send`: `add_hidden_recipients`, then `Message(mime_content=raw)`: `send_and_save()` with `folder=account.sent` (CreateItem `SendAndSaveCopy` + `SavedItemFolderId sentitems`), or `send(save_copy=False)` (`SendOnly`).
   - Not done: ItemClass `REPORT.IPM.Note.IPNRN` for `multipart/report` (exchangelib makes `item_class` read-only; would need a Message subclass). Read receipts/DSNs are sent as ordinary messages.
   - Errors: `UnauthorizedError`, `ErrorNonExistentMailbox`, `ErrorInvalidSmtpAddress` (and `ErrorAccessDenied` at login only) → `AuthError`. Other exchangelib errors, `requests` and `OSError` → `BackendError`. Anything else → `BackendError`, with the traceback logged. exchangelib's default `FailFast` retry policy is kept, so a client gets an error quickly instead of waiting through back-offs.
   - HTTP settings are process-wide in exchangelib (class attributes): `BaseProtocol.TIMEOUT = backend.timeout`, `USERAGENT = ewsgw/<version>`, `HTTP_ADAPTER_CLS` = `NoVerifyHTTPAdapter` for `verify_tls = false`, or a small adapter that verifies against `ca_file`.
   - `ewsgw --check` now logs in with every `[[account]]`, then lists the inbox: `login:   'me' (userid@WPROD) -> first.last@aphp.fr (N message(s) in inbox)`. `--user LOGIN` also tests a passthrough login (asks for the password). `--no-login` only validates the config. Exit 1 if a login fails.
   - Tests: `tests/ews_stub.py` is a small threaded HTTP server that speaks the EWS subset we use (Basic auth), so the real exchangelib code runs end to end. The tests assert on the **requests** exchangelib sends (ResolveNames query, mailbox in folder ids, sort order, delete type, changekeys, message disposition, saved folder, MIME with Bcc), and on our handling of results and error codes (auth vs temporary, eviction, TTL, paging, already-deleted items). Limit: the stub's **replies** are modeled on exchangelib's test fixtures and the EWS schema, not recorded from AP-HP, so only the live test proves that parsing works against the real server. If the live test shows differences, record real replies and use them in the stub.
6. ✅ `server.py` wiring, signal handling, systemd unit, README with FDM and dovecot/postfix snippets.
   - Done. `Server(cfg, backend=None)` builds the back end, the `CredentialResolver` and the enabled front ends. `start()` is all or nothing: if one listener cannot bind, the others are stopped. `stop()` stops the front ends, then closes the back end. `frontend/__init__.py` has the lazy registry (`create_frontends`), like the back ends.
   - `run(cfg)` serves until SIGTERM/SIGINT. A second signal kills the process (default handler), in case an Exchange call hangs. Exit codes: 0 normal stop, 1 cannot bind, 2 config error.
   - Graceful SMTP stop: idle connections are dropped at once, but a message being sent gets up to 30 s (`stop_grace`) to finish and be answered. An EWS call in a thread cannot be cancelled, so dropping the client would make it send the message twice. During the wait, new messages get `421 4.3.2`. POP3 sessions are cancelled without UPDATE, as before.
   - `contrib/ewsgw.service`: system unit, `User=ewsgw`, install in `/opt/ewsgw`, config in `/etc/ewsgw`, sandboxed. Checked with `systemd-analyze verify` only, **not yet run as a service**.
   - The fdm, postfix and dovecot snippets in the README come from documentation and are **untested** (none of the three is installed on the dev machine).
   - `tests/test_server.py` includes an end-to-end test of the real process against `ews_stub` (fetch, send, SIGTERM and SIGINT).
   - Live fetch, mark read, trash and send are now possible but still untested. The script of step 7 covers fetch and send, not mark read and trash.
7. ✅ `contrib/live_test.py`: read-only live test of a running ewsgw, for the target environment (Exchange cannot be reached from the dev machine). Run it next to `ewsgw --check -c config.toml --user LOGIN`.
   - Reads credentials from stdin, so several login forms can be tried in one run (`userid@WPROD`, `WPROD\userid`, `first.last@aphp.fr`, a stored account name). One per line, `LOGIN<TAB>PASSWORD` (a single space is accepted when there is no tab), blank lines and `#` comments skipped. On a terminal it prompts instead (password via `getpass`). Passwords are never printed.
   - Reads `-c config.toml` for the POP3/SMTP host and ports (overridable with `--pop3 HOST:PORT` / `--smtp HOST:PORT`).
   - POP3, read-only: CAPA, USER/PASS, STAT, LIST, UIDL (checks UIDs are ≤ 70 characters and unique), TOP of the newest message, and with `--retr` a RETR of the newest message (checks TOP headers match the RETR headers, and reports LIST size vs real size). Never DELE; RSET then QUIT. Skips RETR with a warning if `pop3.mark_read_on_retr` is on.
   - SMTP, read-only: EHLO (AUTH advertised), AUTH PLAIN and AUTH LOGIN each on their own connection, MAIL FROM and RCPT TO the user's own address, then RSET and QUIT, without DATA. An opt-in `--send-self` sends one small test message to the user's own address, to check delivery and the Sent Items copy.
   - Opt-in `--negative`: a wrong password must give `-ERR [AUTH]` and `535`. Off by default, because failed logins count towards AD lockout.
   - Output: one PASS/FAIL line per check with timings (the first login vs a pooled one shows that the session pool works). Exit 1 if any check fails.
   - Done, but **not yet run against Exchange**: only against `FakeBackend` (`tests/test_live_test.py`) and the real process with `ews_stub`. Run it in the target environment, then record the results here.
   - Standard library only, so it runs without the ewsgw package. It reads the TOML itself (host, ports, `mark_read_on_retr`, account addresses) and leaves validation to `ewsgw --check`. A `listen` of `0.0.0.0` or `::` is tested on loopback.
   - Own small POP3 client, because `poplib` rejects lines over 2048 octets. AUTH is done by hand, because `smtplib.login` cannot send non-ASCII passwords.
   - SMTP runs before POP3, so AUTH PLAIN (new Exchange session) and AUTH LOGIN (pooled) can be compared directly. If ewsgw already had a session for that login, both are fast.
   - The gateway does not tell clients the resolved address. "Own address" is `--address`, else the account's address in the config, else the login if it is an address. Otherwise MAIL/RCPT use a placeholder (no DATA is sent) and `--send-self` fails, asking for `--address`. It sends once per address, and arrival is checked by hand.
   - A refused login is not tried again (lockout). `--negative` runs once per run, after the first login that works, with a random password. Exit 2 on bad input or config.
   - Not done, maybe later: an `--auth ntlm|basic|auto` override for `ewsgw --check`, to compare auth types without editing the config.
8. ✅ Docker Compose support: `Dockerfile`, `compose.yaml`, `.dockerignore`, and a README section.
   - Done, but **not yet run against Exchange**: run `docker compose run --rm ewsgw --check --user LOGIN` in the target environment. Tested on the dev machine against `ews_stub`: `--check`, `contrib/live_test.py`, file secrets, health check, relay without AUTH.
   - Two stages: `ghcr.io/astral-sh/uv:0.13.6-python3.15-trixie-slim` builds, `python:3.15-slim-trixie` runs (177 MB, no uv). Keep the Python and Debian versions of both the same.
   - `docker compose stop` during a 14 s send: the client got `250` and the exit code was 0. A second SIGTERM kills the process (143).
   - Host clients appear with the gateway address of the Docker network. The README pins the subnet and allows only the gateway.
   - `.dockerignore` is an allowlist. Runs as 1000:1000 by default (`EWSGW_UID`/`EWSGW_GID`), so the password files can stay mode 600. Root file system read-only, no capabilities.
   - Restart policy `unless-stopped`: unlike systemd, Docker cannot except exit code 2, so an invalid config makes it restart in a loop, with growing delays. Hence `--check` first.
   - Original plan:
     - Base image: Astral's uv image (`ghcr.io/astral-sh/uv`, a slim Debian variant with Python), pinned to a uv and Python version. Pick the exact tag when implementing.
     - Build: `uv sync --locked --no-dev`, with the dependencies in their own layer (`--no-install-project` first, then the project), so that code changes don't reinstall them. Maybe multi-stage, so that the final image does not contain uv.
     - Run as a non-root user, and start `.venv/bin/ewsgw` directly rather than through `uv run`, so that it receives SIGTERM.
     - `init: true`: as PID 1, the process would ignore the second signal (the kernel does not apply default signal actions to PID 1). `stop_grace_period: 60s`: Compose's default of 10 s is shorter than the 30 s given to messages being sent.
     - Config mounted read-only. Passwords through Compose `secrets` (`/run/secrets/...`) with the existing `*_password_file` keys, so no code change is needed. The files must be readable by the container user.
     - Listeners: inside the container they must listen on `0.0.0.0`, so publish the ports on the host's loopback only (`127.0.0.1:1110:1110`, `127.0.0.1:1025:1025`), because there is no TLS yet.
     - `smtp.allow_unauthenticated_from`: clients on the host may appear with the Docker bridge address instead of `127.0.0.1`. Check this and document it. Allowing the bridge network lets every container on it send mail.
     - `.dockerignore` must exclude `resources/` (personal davmail config), `config.toml`, `.git` and `.venv`.
     - Optional: a `healthcheck` that connects to the POP3 port with Python and reads the `+OK` banner, without logging in.
     - Check: `docker compose config`, a build, a run against `ews_stub`, and `docker compose stop` during a send. Then `docker compose run --rm ewsgw --check` against Exchange from the target environment.

## Later (nice to have)
Not part of steps 1–8. Each one is a new front end in the registry plus a new backend Protocol. POP3/SMTP stay untouched.

### LDAP front end
- Address-book lookups (GAL) for mail clients. Adds `search_people()` to the backend, using EWS ResolveNames (`Protocol.resolve_names`).

### CalDAV front end (read-only)
- Goal: see the Exchange calendar in CalDAV clients (khal/vdirsyncer, Thunderbird, DAVx⁵). No writes: PUT/DELETE answer `403`. davmail's CalDAV is two-way; that is deliberately out of scope.
- **Backend**: a `CalendarSession` Protocol next to `MailSession`, served from the same pooled `Account`:
  - `list_events(start, end)`: `account.calendar.view(start, end)` (`folders/collections.py:94`). Exchange expands recurring events itself.
  - `changes(sync_state)`: `sync_items` (`folders/collections.py:472`). Gives the collection CTag / `sync-collection` token, so clients only fetch what changed.
  - `get_ics(uid)`: builds a VCALENDAR from the typed `CalendarItem` fields (`uid`, `start`/`end`, `is_all_day`, `location`, `body`, `organizer`, attendees, `recurrence` → RRULE, `deleted_occurrences` → EXDATE, `modified_occurrences` → RECURRENCE-ID overrides). Windows time zone ids go through `EWSTimeZone.from_ms_id`. ETag = EWS `changekey`. Fallback if that turns out lossy: clean up the item's `mime_content`, as davmail does.
- **iCalendar**: exchangelib has no iCalendar support. Add the `icalendar` dependency (only needed when CalDAV is enabled).
- **Front end** (`frontend/caldav.py`): a small HTTP/1.1 server, either `aiohttp` or hand-rolled on asyncio like POP3. HTTP Basic auth through `CredentialResolver`. Supported WebDAV subset:
  - `OPTIONS`, and `/.well-known/caldav` redirecting to the principal
  - `PROPFIND` depth 0/1 on the principal, the calendar home and the calendar (current-user-principal, calendar-home-set, resourcetype, getctag, getetag, supported-calendar-component-set)
  - `REPORT` calendar-query (time-range), calendar-multiget, sync-collection
  - `GET` of single events. XML is handled with ElementTree.
- **Config**: a `[caldav]` section (enabled, listen, port, `past_days` like davmail's `caldavPastDelay`, idle_timeout). TLS hook as for POP3.
- **Tests**: FakeBackend calendar data. Unit tests for fields → iCalendar (recurrence, all-day, time zones, exceptions). Each REPORT/PROPFIND checked against recorded requests from vdirsyncer and Thunderbird.
- Size: roughly POP3 + SMTP together. Two-way support later would mostly mean the reverse iCalendar → `CalendarItem` mapping (`save(send_meeting_invitations=...)`, `accept`/`decline` already exist in exchangelib).

## Verification
- `uv run ruff check && uv run ruff format --check && uv run ty check && uv run pytest`. All four must pass at each step. Tests use stdlib `poplib` and `smtplib` clients (run via `asyncio.to_thread`) against the real listeners with FakeBackend. They cover:
  - POP3: full session, UIDL length ≤ 70, dot-stuffing round-trip, TOP, DELE+RSET, DELE+QUIT reaching `trash`, bad-password `-ERR`.
  - SMTP: AUTH PLAIN/LOGIN, refused without AUTH, Bcc added for hidden recipients, backend error giving `451`.
- Unit tests for config parsing errors and for the Bcc header injection.
- Live test against Exchange:
  - `ewsgw --check -c config.toml` (stored accounts) or `ewsgw --check -c config.toml --user userid@WPROD` (passthrough) logs in and prints the resolved SMTP address and inbox count. With `--log-level DEBUG` exchangelib logs the server version and auth type it detected (`exchangelib.util` and `spnego` stay at INFO: they would log the Basic auth password, message XML and NTLM tokens). ✅ Passed 2026-12-23 with `userid@WPROD` and with the email address.
  - `contrib/live_test.py -c config.toml --retr` (step 7), then `--send-self`. Then `fdm -kv -a ewsgw fetch` with `keep` so nothing is deleted at first.
  - `swaks --server 127.0.0.1:1025 --auth PLAIN --au userid@WPROD --to self@…` and check the message arrives and shows up in Sent Items.
- Run alongside davmail on different ports before switching FDM over.
