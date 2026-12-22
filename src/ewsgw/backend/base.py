"""The protocol-agnostic seam between front ends and Exchange back ends.

Front ends (POP3, SMTP, later LDAP) only ever talk to a `Backend` and the
`MailSession` objects it opens. A back end (EWS today, Graph or ActiveSync
later) implements these two Protocols; ty checks the implementations
structurally, so a new back end needs no base class.

All methods are coroutines. A back end built on a blocking library runs its
calls in a worker thread (``asyncio.to_thread``) so the event loop never blocks.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from ewsgw.config import Secret

__all__ = [
    "MAX_UID_LENGTH",
    "AuthError",
    "Backend",
    "BackendError",
    "ExchangeCredentials",
    "MailSession",
    "MessageRef",
    "stable_uid",
]

#: RFC 1939: a unique-id is 1 to 70 characters in the range 0x21 to 0x7E.
MAX_UID_LENGTH = 70


class BackendError(Exception):
    """The back end failed (network, server error, unexpected reply).

    Front ends turn this into a temporary failure (POP3 ``-ERR``, SMTP ``451``).
    """


class AuthError(BackendError):
    """The Exchange credentials were refused, or the mailbox does not exist."""


@dataclass(frozen=True)
class ExchangeCredentials:
    """What a back end needs to log in to one mailbox.

    ``login`` is passed to Exchange as-is (``user@DOMAIN``, ``DOMAIN\\user`` or a
    UPN). ``email`` is the primary SMTP address when it is known (configured, or
    the login is itself an address); otherwise the back end resolves it.
    """

    login: str
    password: Secret
    email: str | None = None

    def fingerprint(self) -> str:
        """A stable key for caching sessions: changes when login or password do.

        ``Secret`` compares without its value, so equality of two
        `ExchangeCredentials` ignores the password; use this instead.
        """
        h = hashlib.sha256()
        h.update(self.login.encode())
        h.update(b"\0")
        h.update(self.password.value.encode())
        return h.hexdigest()


@dataclass(frozen=True)
class MessageRef:
    """One message of a mailbox listing.

    ``uid`` is unique and stable across sessions (POP3 UIDL), at most
    `MAX_UID_LENGTH` printable characters. ``size`` is the size in octets as the
    back end reports it; it may be approximate. ``handle`` is opaque to front
    ends: the back end's own reference to the message (for EWS, the ItemId).
    """

    uid: str
    size: int
    handle: object = field(compare=False, repr=False)


def stable_uid(backend_id: str) -> str:
    """Derive an RFC 1939-compliant UID from a back-end id of any length."""
    return hashlib.sha1(backend_id.encode(), usedforsecurity=False).hexdigest()


@runtime_checkable
class MailSession(Protocol):
    """A logged-in mailbox. Obtained from `Backend.open`.

    Sessions may be pooled and shared by the back end, so front ends never close
    them. Every method may raise `BackendError` (or `AuthError` if the
    credentials stopped working).
    """

    @property
    def email(self) -> str:
        """The mailbox's primary SMTP address."""
        ...

    async def list_inbox(self) -> list[MessageRef]:
        """All messages in the inbox, oldest first."""
        ...

    async def fetch(self, ref: MessageRef) -> bytes:
        """The raw RFC 5322 message, with CRLF line endings."""
        ...

    async def mark_read(self, refs: Sequence[MessageRef]) -> None:
        """Mark the messages as read. An empty sequence is a no-op."""
        ...

    async def trash(self, refs: Sequence[MessageRef]) -> None:
        """Move the messages to Deleted Items. An empty sequence is a no-op."""
        ...

    async def send(self, mime: bytes, rcpt_to: Sequence[str], save_copy: bool) -> None:
        """Send a raw RFC 5322 message to the envelope recipients ``rcpt_to``.

        Recipients missing from the To/Cc/Bcc headers are still delivered (as
        Bcc). With ``save_copy``, a copy is kept in Sent Items.
        """
        ...


@runtime_checkable
class Backend(Protocol):
    """A connection to one Exchange service, opening sessions for mailboxes."""

    async def open(self, creds: ExchangeCredentials) -> MailSession:
        """Log in and return a session. Raises `AuthError` or `BackendError`."""
        ...

    async def close(self) -> None:
        """Release every pooled session and connection."""
        ...
