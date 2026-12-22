"""The contract every front end (POP3, SMTP, later LDAP/CalDAV) implements."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

__all__ = ["Frontend"]


@runtime_checkable
class Frontend(Protocol):
    """A network listener serving clients from a `Backend`.

    ``start`` binds and returns once the listener accepts connections (it raises
    ``OSError`` if the address cannot be bound). ``stop`` closes the listener
    and ends the open client connections. Listener TLS is passed to the
    constructor as an ``ssl.SSLContext`` (``None`` = plain text).
    """

    name: str

    async def start(self) -> None: ...

    async def stop(self) -> None: ...

    @property
    def addresses(self) -> list[tuple[str, int]]:
        """The bound (host, port) pairs; useful when configured with port 0."""
        ...
