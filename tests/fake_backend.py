"""In-memory `Backend` for front-end tests.

Mailboxes are keyed by Exchange login. Every effect a front end can have is
recorded (``sent``, ``trashed``, ``read``) so tests can assert on it, and any
operation can be made to fail with ``FakeBackend.fail(op, exc)``.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from ewsgw.backend import (
    AuthError,
    Backend,
    BackendError,
    ExchangeCredentials,
    MailSession,
    MessageRef,
    stable_uid,
)
from ewsgw.backend.mime import add_hidden_recipients


@dataclass
class FakeMessage:
    id: str
    raw: bytes
    is_read: bool = False


@dataclass
class SentMessage:
    mime: bytes
    rcpt_to: list[str]
    save_copy: bool


@dataclass
class FakeMailbox:
    password: str
    email: str
    inbox: list[FakeMessage] = field(default_factory=list)
    trashed: list[FakeMessage] = field(default_factory=list)
    sent: list[SentMessage] = field(default_factory=list)
    _next_id: int = 0

    def add(self, raw: bytes | str) -> FakeMessage:
        """Append a message to the inbox. ``str`` is encoded and given CRLF endings."""
        if isinstance(raw, str):
            raw = raw.replace("\r\n", "\n").replace("\n", "\r\n").encode()
        self._next_id += 1
        # Long, like real EWS ItemIds, so UIDs must be derived from them.
        msg = FakeMessage(id=f"AAMkAG{self._next_id:04d}" + "x" * 140, raw=raw)
        self.inbox.append(msg)
        return msg

    def find(self, ref: MessageRef) -> FakeMessage:
        for msg in self.inbox:
            if msg.id == ref.handle:
                return msg
        raise BackendError(f"no such message: {ref.uid}")


class FakeSession:
    def __init__(self, backend: FakeBackend, mailbox: FakeMailbox) -> None:
        self._backend = backend
        self._mailbox = mailbox

    @property
    def email(self) -> str:
        return self._mailbox.email

    async def list_inbox(self) -> list[MessageRef]:
        self._backend.check("list_inbox")
        return [
            MessageRef(uid=stable_uid(m.id), size=len(m.raw), handle=m.id)
            for m in self._mailbox.inbox
        ]

    async def fetch(self, ref: MessageRef) -> bytes:
        self._backend.check("fetch")
        return self._mailbox.find(ref).raw

    async def mark_read(self, refs: Sequence[MessageRef]) -> None:
        self._backend.check("mark_read")
        for ref in refs:
            self._mailbox.find(ref).is_read = True

    async def trash(self, refs: Sequence[MessageRef]) -> None:
        self._backend.check("trash")
        msgs = [self._mailbox.find(ref) for ref in refs]
        for msg in msgs:
            self._mailbox.inbox.remove(msg)
            self._mailbox.trashed.append(msg)

    async def send(self, mime: bytes, rcpt_to: Sequence[str], save_copy: bool) -> None:
        self._backend.check("send")
        # Like a real back end: envelope-only recipients become Bcc.
        mime = add_hidden_recipients(mime, rcpt_to)
        self._mailbox.sent.append(SentMessage(mime, list(rcpt_to), save_copy))


class FakeBackend:
    def __init__(self) -> None:
        self.mailboxes: dict[str, FakeMailbox] = {}
        self.opened: list[ExchangeCredentials] = []
        self.closed = False
        self._failures: dict[str, BackendError] = {}

    def add_mailbox(self, login: str, password: str, email: str | None = None) -> FakeMailbox:
        mailbox = FakeMailbox(
            password=password, email=email or f"{login.split('@')[0]}@example.org"
        )
        self.mailboxes[login] = mailbox
        return mailbox

    def fail(self, op: str, exc: BackendError | None = None) -> None:
        """Make ``op`` (``open``, ``list_inbox``, ``send``…) raise from now on."""
        self._failures[op] = exc or BackendError(f"{op} failed")

    def check(self, op: str) -> None:
        if op in self._failures:
            raise self._failures[op]

    async def open(self, creds: ExchangeCredentials) -> MailSession:
        self.check("open")
        mailbox = self.mailboxes.get(creds.login)
        if mailbox is None or mailbox.password != creds.password.value:
            raise AuthError(f"login failed for {creds.login}")
        self.opened.append(creds)
        return FakeSession(self, mailbox)

    async def close(self) -> None:
        self.closed = True


# Static check (ty) that the fake implements the Protocols.
_backend: type[Backend] = FakeBackend
_session: type[MailSession] = FakeSession
