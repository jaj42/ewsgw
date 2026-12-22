"""POP3 server (RFC 1939, plus CAPA and response codes from RFC 2449/3206).

One asyncio task per connection, using the AUTHORIZATION -> TRANSACTION ->
UPDATE states:

* The inbox is listed once, right after PASS. That list stays fixed for the
  whole session, so message numbers and sizes don't change.
* DELE only marks a message and RSET clears the marks. The marked messages are
  moved to Deleted Items at QUIT. If the connection drops or times out first,
  nothing is deleted.
* Each mailbox can have only one TRANSACTION session at a time ("maildrop
  lock"). A second login gets ``-ERR [IN-USE]``.

TLS hook: pass an ``ssl.SSLContext`` as ``ssl`` for POP3S. STLS is not
implemented yet.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import ssl as ssl_
from collections.abc import Awaitable, Callable

from ewsgw.auth import CredentialResolver
from ewsgw.backend.base import AuthError, Backend, BackendError, MailSession, MessageRef
from ewsgw.config import Pop3Config

__all__ = ["Pop3Server", "dot_stuff", "top_of"]

log = logging.getLogger("ewsgw.pop3")

#: Longest accepted command line. RFC 2449 allows 255 octets; leave room for long passwords.
MAX_LINE = 1024

CAPABILITIES = (
    "USER",
    "TOP",
    "UIDL",
    "PIPELINING",
    "RESP-CODES",
    "AUTH-RESP-CODE",
    "IMPLEMENTATION ewsgw",
)

_NEWLINE_RE = re.compile(rb"\r?\n")
_LEADING_DOT_RE = re.compile(rb"^\.", re.MULTILINE)


def _crlf(data: bytes) -> bytes:
    """Normalize line endings to CRLF and make sure non-empty data ends with one."""
    data = _NEWLINE_RE.sub(b"\r\n", data)
    if data and not data.endswith(b"\r\n"):
        data += b"\r\n"
    return data


def dot_stuff(data: bytes) -> bytes:
    """Multi-line response body: CRLF lines, leading dots doubled, ``.`` terminator."""
    return _LEADING_DOT_RE.sub(b"..", _crlf(data)) + b".\r\n"


def top_of(data: bytes, lines: int) -> bytes:
    """The header block, the blank separator line, and the first ``lines`` body lines."""
    data = _crlf(data)
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        return data  # headers only
    body_lines = body.split(b"\r\n")
    if body_lines[-1] == b"":
        body_lines.pop()
    return head + b"\r\n\r\n" + b"".join(line + b"\r\n" for line in body_lines[:lines])


class _PopError(Exception):
    """Answered with ``-ERR <message>``; the session goes on."""


class Pop3Server:
    """The POP3 front end. Implements `ewsgw.frontend.base.Frontend`."""

    name = "pop3"

    def __init__(
        self,
        cfg: Pop3Config,
        backend: Backend,
        resolver: CredentialResolver,
        *,
        ssl: ssl_.SSLContext | None = None,
        auth_failure_delay: float = 1.0,
    ) -> None:
        self.cfg = cfg
        self.backend = backend
        self.resolver = resolver
        self.auth_failure_delay = auth_failure_delay
        self._ssl = ssl
        self._server: asyncio.Server | None = None
        self._connections: set[asyncio.Task[None]] = set()
        self._locked: set[str] = set()  # mailboxes with a session in TRANSACTION state

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._on_connect, self.cfg.listen, self.cfg.port, ssl=self._ssl, limit=MAX_LINE
        )
        for host, port in self.addresses:
            log.info("POP3 listening on %s:%d", host, port)

    async def stop(self) -> None:
        if self._server is None:
            return
        self._server.close()
        for task in list(self._connections):
            task.cancel()
        await asyncio.gather(*self._connections, return_exceptions=True)
        await self._server.wait_closed()
        self._server = None

    @property
    def addresses(self) -> list[tuple[str, int]]:
        if self._server is None:
            return []
        return [s.getsockname()[:2] for s in self._server.sockets]

    async def _on_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self._connections.add(task)
        try:
            await _Pop3Session(self, reader, writer).run()
        finally:
            self._connections.discard(task)

    def lock(self, mailbox: str) -> bool:
        key = mailbox.lower()
        if key in self._locked:
            return False
        self._locked.add(key)
        return True

    def unlock(self, mailbox: str) -> None:
        self._locked.discard(mailbox.lower())


Handler = Callable[[str], Awaitable[bool]]


class _Pop3Session:
    def __init__(
        self, server: Pop3Server, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.server = server
        self.reader = reader
        self.writer = writer
        peer = writer.get_extra_info("peername")
        self.peer = f"{peer[0]}:{peer[1]}" if isinstance(peer, tuple) else str(peer)
        self.user: str | None = None  # from USER, waiting for PASS
        self.login: str | None = None  # after a successful PASS
        self.mail: MailSession | None = None
        self.messages: list[MessageRef] = []
        self.deleted: set[int] = set()  # 0-based indexes into messages
        self.retrieved = 0
        self.trashed = 0
        self._cache: tuple[int, bytes] | None = None  # last fetched message

        self.auth_handlers: dict[str, Handler] = {
            "CAPA": self.cmd_capa,
            "USER": self.cmd_user,
            "PASS": self.cmd_pass,
            "QUIT": self.cmd_quit,
        }
        self.trans_handlers: dict[str, Handler] = {
            "CAPA": self.cmd_capa,
            "STAT": self.cmd_stat,
            "LIST": self.cmd_list,
            "UIDL": self.cmd_uidl,
            "RETR": self.cmd_retr,
            "TOP": self.cmd_top,
            "DELE": self.cmd_dele,
            "RSET": self.cmd_rset,
            "NOOP": self.cmd_noop,
            "QUIT": self.cmd_quit,
        }

    # ---- I/O ------------------------------------------------------------- #

    async def send(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def ok(self, text: str = "", body: bytes | None = None) -> None:
        line = f"+OK {text}".rstrip() + "\r\n"
        await self.send(line.encode() + (dot_stuff(body) if body is not None else b""))

    async def err(self, text: str) -> None:
        await self.send(f"-ERR {text}\r\n".encode())

    async def run(self) -> None:
        log.debug("%s: connected", self.peer)
        try:
            await self.ok("ewsgw POP3 server ready")
            while True:
                try:
                    raw = await asyncio.wait_for(
                        self.reader.readline(), self.server.cfg.idle_timeout
                    )
                except TimeoutError:
                    log.info("%s: idle timeout, closing", self.peer)
                    break
                except ValueError:  # longer than the reader's limit
                    await self.err("line too long")
                    break
                if not raw:
                    break
                if not await self.dispatch(raw):
                    break
        except (ConnectionError, asyncio.IncompleteReadError) as e:
            log.debug("%s: connection lost: %s", self.peer, e)
        except asyncio.CancelledError:
            log.debug("%s: closed by server shutdown", self.peer)
            raise
        except Exception:
            log.exception("%s: internal error", self.peer)
            with contextlib.suppress(Exception):
                await self.err("[SYS/TEMP] internal server error")
        finally:
            self.end()
            self.writer.close()
            with contextlib.suppress(Exception):
                await self.writer.wait_closed()

    def end(self) -> None:
        if self.mail is not None:
            self.server.unlock(self.mail.email)
            log.info(
                "%s: %s logged out: %d messages, %d retrieved, %d deleted",
                self.peer,
                self.login,
                len(self.messages),
                self.retrieved,
                self.trashed,
            )
            self.mail = None

    async def dispatch(self, raw: bytes) -> bool:
        """Handle one command line. Returns False to close the connection."""
        try:
            line = raw.decode()
        except UnicodeDecodeError:
            line = raw.decode("latin-1")
        line = line.rstrip("\r\n")
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if cmd == "PASS":
            log.debug("%s: C: PASS ****", self.peer)
        else:
            log.debug("%s: C: %s", self.peer, line)

        handlers = self.trans_handlers if self.mail is not None else self.auth_handlers
        handler = handlers.get(cmd)
        if handler is None:
            if cmd in self.auth_handlers or cmd in self.trans_handlers:
                await self.err("command not valid in this state")
            else:
                await self.err("unknown command")
            return True
        try:
            return await handler(arg)
        except _PopError as e:
            await self.err(str(e))
            return True
        except AuthError as e:
            log.warning("%s: %s: Exchange refused the credentials: %s", self.peer, self.login, e)
            await self.err("[SYS/TEMP] Exchange refused the credentials")
            return True
        except BackendError as e:
            log.warning("%s: %s: %s failed: %s", self.peer, self.login, cmd, e)
            await self.err("[SYS/TEMP] Exchange error, try again later")
            return True

    # ---- helpers --------------------------------------------------------- #

    def msg_index(self, arg: str) -> int:
        """0-based index of a message number argument that is not deleted."""
        arg = arg.strip()
        if not arg.isdigit():
            raise _PopError("expected a message number")
        n = int(arg)
        if not 1 <= n <= len(self.messages) or (n - 1) in self.deleted:
            raise _PopError(f"no such message: {n}")
        return n - 1

    async def fetch(self, i: int) -> bytes:
        if self._cache is not None and self._cache[0] == i:
            return self._cache[1]
        assert self.mail is not None
        data = await self.mail.fetch(self.messages[i])
        self._cache = (i, data)
        return data

    def live(self) -> list[int]:
        return [i for i in range(len(self.messages)) if i not in self.deleted]

    # ---- AUTHORIZATION --------------------------------------------------- #

    async def cmd_capa(self, arg: str) -> bool:
        await self.ok("capability list follows", "\r\n".join(CAPABILITIES).encode())
        return True

    async def cmd_user(self, arg: str) -> bool:
        user = arg.strip()
        if not user:
            raise _PopError("expected a user name")
        self.user = user
        await self.ok("send PASS")
        return True

    async def cmd_pass(self, arg: str) -> bool:
        # The password is the rest of the line, spaces included.
        if self.user is None:
            raise _PopError("send USER first")
        user, self.user = self.user, None
        creds = self.server.resolver.resolve(user, arg)
        mail: MailSession | None = None
        if creds is not None:
            try:
                mail = await self.server.backend.open(creds)
            except AuthError as e:
                log.debug("%s: %s", self.peer, e)
            except BackendError as e:
                log.warning("%s: %s: cannot open the mailbox: %s", self.peer, user, e)
                raise _PopError("[SYS/TEMP] Exchange is unavailable, try again later") from e
        if mail is None:
            log.warning("%s: login failed for %r", self.peer, user)
            await asyncio.sleep(self.server.auth_failure_delay)
            raise _PopError("[AUTH] invalid user name or password")

        if not self.server.lock(mail.email):
            log.warning("%s: %s: mailbox in use by another session", self.peer, user)
            raise _PopError("[IN-USE] mailbox is already in use")
        try:
            messages = await mail.list_inbox()
        except BackendError as e:
            self.server.unlock(mail.email)
            log.warning("%s: %s: cannot list the inbox: %s", self.peer, user, e)
            raise _PopError("[SYS/TEMP] cannot list the inbox, try again later") from e

        self.mail, self.login, self.messages = mail, user, messages
        log.info("%s: %s logged in (%s), %d messages", self.peer, user, mail.email, len(messages))
        await self.ok(f"{len(messages)} messages")
        return True

    async def cmd_quit(self, arg: str) -> bool:
        if self.mail is None or not self.deleted:
            await self.ok("bye")
            return False
        # UPDATE state.
        refs = [self.messages[i] for i in sorted(self.deleted)]
        try:
            await self.mail.trash(refs)
        except BackendError as e:
            log.warning(
                "%s: %s: cannot delete %d messages: %s", self.peer, self.login, len(refs), e
            )
            await self.err("[SYS/TEMP] deleted messages were not removed")
            return False
        self.trashed = len(refs)
        await self.ok(f"bye, {len(refs)} messages deleted")
        return False

    # ---- TRANSACTION ----------------------------------------------------- #

    async def cmd_stat(self, arg: str) -> bool:
        live = self.live()
        await self.ok(f"{len(live)} {sum(self.messages[i].size for i in live)}")
        return True

    async def cmd_list(self, arg: str) -> bool:
        if arg.strip():
            i = self.msg_index(arg)
            await self.ok(f"{i + 1} {self.messages[i].size}")
        else:
            lines = [f"{i + 1} {self.messages[i].size}" for i in self.live()]
            await self.ok("scan listing follows", "\r\n".join(lines).encode())
        return True

    async def cmd_uidl(self, arg: str) -> bool:
        if arg.strip():
            i = self.msg_index(arg)
            await self.ok(f"{i + 1} {self.messages[i].uid}")
        else:
            lines = [f"{i + 1} {self.messages[i].uid}" for i in self.live()]
            await self.ok("unique-id listing follows", "\r\n".join(lines).encode())
        return True

    async def cmd_retr(self, arg: str) -> bool:
        i = self.msg_index(arg)
        data = await self.fetch(i)
        await self.ok(f"{len(data)} octets", data)
        self.retrieved += 1
        if self.server.cfg.mark_read_on_retr:
            assert self.mail is not None
            try:
                await self.mail.mark_read([self.messages[i]])
            except BackendError as e:
                log.warning("%s: %s: cannot mark message read: %s", self.peer, self.login, e)
        return True

    async def cmd_top(self, arg: str) -> bool:
        parts = arg.split()
        if len(parts) != 2 or not parts[1].isdigit():
            raise _PopError("usage: TOP msg lines")
        i = self.msg_index(parts[0])
        data = await self.fetch(i)
        await self.ok("top of message follows", top_of(data, int(parts[1])))
        return True

    async def cmd_dele(self, arg: str) -> bool:
        i = self.msg_index(arg)
        self.deleted.add(i)
        await self.ok(f"message {i + 1} deleted")
        return True

    async def cmd_rset(self, arg: str) -> bool:
        self.deleted.clear()
        await self.ok(f"{len(self.messages)} messages")
        return True

    async def cmd_noop(self, arg: str) -> bool:
        await self.ok()
        return True
