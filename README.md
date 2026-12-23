# ewsgw

A small gateway that gives standard mail tools access to a Microsoft Exchange mailbox through EWS:

- **POP3** to fetch the inbox (deleted messages go to Deleted Items)
- **SMTP** to send, with a copy in Sent Items

It covers the parts of [davmail](https://davmail.sourceforge.net/) needed for fetching and sending mail.
Python 3.11 or later.

**The listeners have no TLS yet**: passwords and mail cross them in clear text. Keep them on `127.0.0.1`.
The connection to Exchange uses HTTPS.

## Quick start

```sh
mkdir -p ~/.config/ewsgw
cp config.example.toml ~/.config/ewsgw/config.toml    # then edit it
uv run ewsgw --check --user userid@WPROD              # test the config and the Exchange login
uv run ewsgw                                          # serve; Ctrl-C stops
```

All settings are described in `config.example.toml`. Use another file with `-c FILE` or `$EWSGW_CONFIG`.

There are two ways to log in, set by `[auth] mode` (`both` allows either):

- `passthrough`: clients send their Exchange login and password.
- `stored`: clients use a local name and password from an `[[account]]` section, which holds the Exchange credentials.

`--check` tests every `[[account]]`, plus the login given with `--user`. Add `--no-login` to validate the file only.

## Run as a system service

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ewsgw
sudo python3 -m venv /opt/ewsgw
sudo /opt/ewsgw/bin/pip install .
sudo install -d -m 750 -g ewsgw /etc/ewsgw
sudo install -m 640 -g ewsgw config.example.toml /etc/ewsgw/config.toml    # then edit it
sudo -u ewsgw /opt/ewsgw/bin/ewsgw --check -c /etc/ewsgw/config.toml
sudo install -m 644 contrib/ewsgw.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ewsgw
journalctl -u ewsgw -f
```

The service cannot read `/home`, so keep password files in `/etc/ewsgw` (`root:ewsgw`, mode 640).

On SIGTERM or SIGINT, ewsgw waits up to 30 s for messages being sent. A second signal kills it at once.
POP3 sessions are closed without applying their deletions.

Exit codes: 0 = stopped normally, 1 = error (for example, a port in use), 2 = invalid configuration.

## Run with Docker Compose

`compose.yaml` builds the image and publishes both ports on `127.0.0.1` of the host. In the directory of
this README:

```sh
install -m 600 config.example.toml config.toml         # then edit it, see below
docker compose build
docker compose run --rm ewsgw --check --user userid@WPROD
docker compose up -d
docker compose logs -f
```

- In `config.toml`, set `listen = "0.0.0.0"` in `[pop3]` and `[smtp]`, and keep the ports 1110 and 1025. To
  use other ports on the host, change `ports` in `compose.yaml`.
- The container runs as user 1000:1000, which must be able to read `config.toml` and the password files. If
  your user is different, put `EWSGW_UID=…` and `EWSGW_GID=…` in `.env`.
- After editing `config.toml`: `docker compose restart`. After updating ewsgw: `docker compose up -d --build`.
- The health check uses POP3. Change or remove it if you disable `[pop3]`.

For stored accounts, put each password in a file in `secrets/` (mode 600; git ignores this directory),
uncomment both `secrets` parts of `compose.yaml`, and point the account to the file:

```toml
exchange_password_file = "/run/secrets/exchange_password"
```

To send without AUTH, `127.0.0.1` does not work in `allow_unauthenticated_from`: clients on the host appear
with the gateway address of the Docker network. Give that network a fixed subnet, at the end of `compose.yaml`:

```yaml
networks:
  default:
    ipam:
      config:
        - subnet: 172.30.25.0/24
          gateway: 172.30.25.1
```

and allow the gateway only: `allow_unauthenticated_from = ["172.30.25.1"]`. Every program on the host can then
send as `default_account`. Allowing the whole subnet would also include every container on that network.

## Client configuration

These snippets have not been tested against ewsgw yet.

### Fetch with fdm, deliver with dovecot-lda

`~/.fdm.conf` (mode 600). `dovecot-lda` may be in `/usr/lib/dovecot` on your system.

```
action "inbox" pipe "/usr/libexec/dovecot/dovecot-lda"

account "exchange" pop3 server "127.0.0.1" port 1110
    user "userid@WPROD" pass "secret"
    new-only cache "~/.fdm.exchange.cache" keep

match all action "inbox"
```

With `keep`, mail stays in the Exchange inbox, and the cache avoids fetching it twice. Once you trust the
setup, remove the `new-only … keep` line: fetched mail then moves to Deleted Items.

Only one POP3 session per mailbox can be open at a time. A second one gets `-ERR [IN-USE]`.

### Send with postfix

`/etc/postfix/main.cf`:

```
relayhost = [127.0.0.1]:1025
smtp_sasl_auth_enable = yes
smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd
smtp_sasl_security_options = noanonymous
```

`/etc/postfix/sasl_passwd` (mode 600, then run `postmap /etc/postfix/sasl_passwd`):

```
[127.0.0.1]:1025 userid@WPROD:secret
```

If your postfix has no `hash` support, use `lmdb:` instead.

To send without AUTH, drop the `smtp_sasl_*` lines and let ewsgw use a stored account:

```toml
[smtp]
allow_unauthenticated_from = ["127.0.0.1", "::1"]
default_account = "me"
```

Every local user can then send as that account.

### Send with dovecot submission

```
protocols = $protocols submission
submission_relay_host = 127.0.0.1
submission_relay_port = 1025
submission_relay_ssl = no
submission_relay_user = userid@WPROD
submission_relay_password = secret
```

This is dovecot 2.3 syntax. In 2.4, use `protocols { submission = yes }` for the first line.

## Live test

`contrib/live_test.py` tests a running ewsgw over POP3 and SMTP with your real mailbox. It only needs Python,
and reads one `LOGIN<TAB>PASSWORD` per line, or prompts on a terminal:

```sh
python3 contrib/live_test.py -c config.toml                      # prompts
python3 contrib/live_test.py -c config.toml --retr < logins.txt
```

By default nothing is sent, deleted or marked read. Options:

- `--retr` also fetches the newest message in full (skipped if `mark_read_on_retr` is on).
- `--send-self` sends one small message to your own address. Add `--address` if the login is not an address.
- `--negative` also tries a wrong password, once over POP3 and once over SMTP. This counts towards account lockout.

The first `AUTH` logs in to Exchange and the second should reuse that session, so it should be much faster.
Stop other POP3 clients during the test, or it may get `-ERR [IN-USE]`.

## Development

```sh
uv run ruff check && uv run ruff format --check && uv run ty check && uv run pytest
```

`plan.md` has the design and the roadmap.
