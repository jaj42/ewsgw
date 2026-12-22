"""Exchange Web Services back end, built on exchangelib.

exchangelib is synchronous (``requests``) and untyped. Every call into it runs
in a worker thread (``asyncio.to_thread``) and stays inside this module, behind
the typed `Backend` / `MailSession` Protocols.

Sessions are pooled by credential fingerprint with a sliding TTL
(``backend.session_ttl``), so a client polling every few minutes reuses the
logged-in `Account`: no new server-version probe, NTLM handshake or SMTP-address
lookup each time. An `AuthError` from any call evicts the session.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar, cast

import requests
from exchangelib import (
    BASIC,
    DELEGATE,
    NTLM,
    Account,
    Configuration,
    Credentials,
    Message,
)
from exchangelib.errors import (
    ErrorAccessDenied,
    ErrorInvalidSmtpAddress,
    ErrorItemNotFound,
    ErrorNonExistentMailbox,
    EWSError,
    UnauthorizedError,
)
from exchangelib.items import MOVE_TO_DELETED_ITEMS
from exchangelib.properties import Mailbox
from exchangelib.protocol import BaseProtocol, NoVerifyHTTPAdapter, Protocol
from requests.adapters import HTTPAdapter

from ewsgw import __version__
from ewsgw.backend.base import (
    AuthError,
    Backend,
    BackendError,
    ExchangeCredentials,
    MailSession,
    MessageRef,
    stable_uid,
)
from ewsgw.backend.mime import add_hidden_recipients
from ewsgw.config import BackendConfig

__all__ = ["EwsBackend", "EwsSession", "normalize_crlf", "resolve_query"]

log = logging.getLogger("ewsgw.ews")

T = TypeVar("T")

_AUTH_TYPES: dict[str, str | None] = {"auto": None, "ntlm": NTLM, "basic": BASIC}

#: exchangelib errors meaning "these credentials cannot use this mailbox".
_AUTH_ERRORS: tuple[type[Exception], ...] = (
    UnauthorizedError,
    ErrorNonExistentMailbox,
    ErrorInvalidSmtpAddress,
)


def map_error(e: BaseException, what: str, *, login: bool = False) -> BackendError:
    """Turn any exception from exchangelib/requests into a `BackendError`.

    At login, "access denied" also means the credentials cannot open the mailbox.
    """
    if isinstance(e, BackendError):
        return e
    if isinstance(e, _AUTH_ERRORS) or (login and isinstance(e, ErrorAccessDenied)):
        return AuthError(f"{what}: {e}")
    if isinstance(e, (EWSError, requests.RequestException, OSError)):
        return BackendError(f"{what}: {type(e).__name__}: {e}")
    # A bug or an exchangelib surprise: keep the traceback in the log, but
    # still give front ends an error they handle.
    log.error("%s: unexpected error", what, exc_info=e)
    return BackendError(f"{what}: unexpected {type(e).__name__}: {e}")


def normalize_crlf(raw: bytes) -> bytes:
    """Give every line a CRLF ending (Exchange MIME content often uses bare LF)."""
    return raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n").replace(b"\n", b"\r\n")


def resolve_query(login: str) -> str:
    """The ResolveNames search string for a login, as davmail builds it.

    ``DOMAIN\\user`` and ``user@DOMAIN`` both search for ``user``; a full email
    address is searched as-is.
    """
    if "\\" in login:
        return login.rsplit("\\", 1)[1]
    local, at, domain = login.partition("@")
    if at and "." not in domain:
        return local
    return login


def pick_mailbox(query: str, results: Sequence[object]) -> str:
    """Choose the primary SMTP address among ResolveNames results.

    Raises `AuthError` when nothing, or more than one mailbox, matches: the
    login cannot be mapped to an address, so set ``email`` for the account.
    """
    mailboxes = [
        r
        for r in results
        if isinstance(r, Mailbox)
        and r.email_address
        and (r.routing_type or "SMTP") == "SMTP"
        and r.mailbox_type in (None, "Mailbox")
    ]
    addrs = list(dict.fromkeys(str(m.email_address) for m in mailboxes))
    if len(addrs) > 1:
        # ANR is a prefix search: prefer an address whose local part is the query.
        exact = [a for a in addrs if a.partition("@")[0].lower() == query.lower()]
        if len(exact) == 1:
            addrs = exact
    if len(addrs) == 1:
        return addrs[0]
    if not addrs:
        raise AuthError(f"ResolveNames({query!r}) found no mailbox; set 'email' for this account")
    raise AuthError(
        f"ResolveNames({query!r}) is ambiguous ({', '.join(addrs[:5])}); "
        "set 'email' for this account"
    )


def _ca_adapter(ca_file: Path) -> type[HTTPAdapter]:
    """An HTTP adapter class that verifies the server against ``ca_file``."""
    bundle = str(ca_file)

    class CaFileHTTPAdapter(HTTPAdapter):
        def cert_verify(self, conn: Any, url: Any, verify: Any, cert: Any) -> None:
            super().cert_verify(conn=conn, url=url, verify=bundle, cert=cert)

        def get_connection_with_tls_context(
            self, request: Any, verify: Any, proxies: Any = None, cert: Any = None
        ) -> Any:
            return super().get_connection_with_tls_context(
                request=request, verify=bundle, proxies=proxies, cert=cert
            )

    return CaFileHTTPAdapter


def configure_exchangelib(cfg: BackendConfig) -> None:
    """Apply the HTTP settings. exchangelib keeps them on a class: process-wide."""
    BaseProtocol.TIMEOUT = cfg.timeout
    BaseProtocol.USERAGENT = f"ewsgw/{__version__}"
    adapter: type[HTTPAdapter] = HTTPAdapter
    if not cfg.verify_tls:
        adapter = NoVerifyHTTPAdapter
    elif cfg.ca_file is not None:
        adapter = _ca_adapter(cfg.ca_file)
    # exchangelib's attribute is untyped; ty infers it as exactly HTTPAdapter.
    cast(Any, BaseProtocol).HTTP_ADAPTER_CLS = adapter


@dataclass
class _ItemHandle:
    """`MessageRef.handle` for EWS. The changekey changes when the item is updated."""

    id: str
    changekey: str | None

    def item_id(self) -> tuple[str, str | None]:
        return (self.id, self.changekey)


def _handle(ref: MessageRef) -> _ItemHandle:
    if not isinstance(ref.handle, _ItemHandle):
        raise BackendError(f"message {ref.uid} does not come from this back end")
    return ref.handle


def _raise_failures(results: Sequence[object], what: str, *, ignore: tuple[type, ...] = ()) -> None:
    """exchangelib bulk calls return exceptions in place of results; raise the first."""
    for r in results:
        if isinstance(r, Exception) and not isinstance(r, ignore):
            raise map_error(r, what)


class EwsSession:
    """One logged-in mailbox. Shared by every client using the same credentials."""

    def __init__(self, backend: EwsBackend, key: str, account: Account) -> None:
        self._backend = backend
        self._key = key
        self._account = account

    @property
    def email(self) -> str:
        return str(self._account.primary_smtp_address)

    @property
    def account(self) -> Account:
        return self._account

    async def _call(self, what: str, fn: Callable[[], T]) -> T:
        try:
            return await asyncio.to_thread(fn)
        except Exception as e:
            err = map_error(e, f"{what} for {self.email}")
            if isinstance(err, AuthError):
                await self._backend.evict(self._key)
            raise err from e

    async def list_inbox(self) -> list[MessageRef]:
        def run() -> list[MessageRef]:
            qs = (
                self._account.inbox.all()
                .only("id", "changekey", "size")
                .order_by("datetime_received")
            )
            refs: list[MessageRef] = []
            for item in qs:
                if isinstance(item, Exception):
                    raise item
                refs.append(
                    MessageRef(
                        uid=stable_uid(item.id),
                        size=int(item.size or 0),
                        handle=_ItemHandle(item.id, item.changekey),
                    )
                )
            return refs

        return await self._call("list inbox", run)

    async def fetch(self, ref: MessageRef) -> bytes:
        h = _handle(ref)

        def run() -> bytes:
            (item,) = list(
                self._account.fetch(
                    ids=[h.item_id()], folder=self._account.inbox, only_fields=["mime_content"]
                )
            )
            if isinstance(item, ErrorItemNotFound):
                raise BackendError(f"message {ref.uid} no longer exists")
            if isinstance(item, Exception):
                raise item
            if not item.mime_content:
                raise BackendError(f"message {ref.uid} has no MIME content")
            return normalize_crlf(bytes(item.mime_content))

        return await self._call("fetch", run)

    async def mark_read(self, refs: Sequence[MessageRef]) -> None:
        handles = [_handle(r) for r in refs]
        if not handles:
            return

        def run() -> None:
            acc = self._account
            items = [
                (Message(account=acc, id=h.id, changekey=h.changekey, is_read=True), ["is_read"])
                for h in handles
            ]
            results = self._account.bulk_update(items=items)
            _raise_failures(results, "mark read", ignore=(ErrorItemNotFound,))
            for h, r in zip(handles, results, strict=True):
                if isinstance(r, tuple):  # (id, new changekey)
                    h.changekey = r[1]

        await self._call("mark read", run)

    async def trash(self, refs: Sequence[MessageRef]) -> None:
        handles = [_handle(r) for r in refs]
        if not handles:
            return

        def run() -> None:
            results = self._account.bulk_delete(
                ids=[h.item_id() for h in handles], delete_type=MOVE_TO_DELETED_ITEMS
            )
            # Already gone (deleted by another client): that is what we wanted.
            _raise_failures(results, "trash", ignore=(ErrorItemNotFound,))

        await self._call("trash", run)

    async def send(self, mime: bytes, rcpt_to: Sequence[str], save_copy: bool) -> None:
        raw = add_hidden_recipients(mime, rcpt_to)

        def run() -> None:
            if save_copy:
                msg = Message(account=self._account, folder=self._account.sent, mime_content=raw)
                msg.send_and_save()
            else:
                msg = Message(account=self._account, mime_content=raw)
                msg.send(save_copy=False)

        await self._call("send", run)


@dataclass
class _PoolEntry:
    session: EwsSession
    expires: float


class EwsBackend:
    """Opens and pools `EwsSession`s against one EWS endpoint."""

    def __init__(self, cfg: BackendConfig, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._cfg = cfg
        self._clock = clock
        self._pool: dict[str, _PoolEntry] = {}
        self._open_locks: dict[str, asyncio.Lock] = {}
        #: login -> primary SMTP address, filled after a successful login.
        self._emails: dict[str, str] = {}
        configure_exchangelib(cfg)

    def _configuration(self, creds: ExchangeCredentials) -> Configuration:
        return Configuration(
            service_endpoint=self._cfg.url,
            credentials=Credentials(creds.login, creds.password.value),
            auth_type=_AUTH_TYPES[self._cfg.auth],
        )

    def _resolve_email(self, config: Configuration, login: str) -> str:
        query = resolve_query(login)
        protocol = Protocol(config=config)
        # Account-less services need the server version first (exchangelib
        # otherwise fails with "'NoneType' object has no attribute 'api_version'").
        _ = protocol.version
        # ErrorNameResolutionNoResults comes back as a result, not raised.
        results = protocol.resolve_names([query])
        email = pick_mailbox(query, results)
        log.info("resolved %s to %s", login, email)
        return email

    def _connect(self, creds: ExchangeCredentials) -> Account:
        """Log in (blocking). Leaves no cached exchangelib state behind on failure."""
        config = self._configuration(creds)
        try:
            email = creds.email or self._emails.get(creds.login)
            if email is None:
                email = self._resolve_email(config, creds.login)
            account = Account(
                primary_smtp_address=email,
                config=config,
                autodiscover=False,
                access_type=DELEGATE,
            )
            # The first real request: checks the credentials and the mailbox,
            # and caches the inbox folder for list_inbox.
            _ = account.inbox
        except BaseException:
            _forget_protocol(config)
            raise
        self._emails[creds.login] = email
        return account

    async def open(self, creds: ExchangeCredentials) -> MailSession:
        key = creds.fingerprint()
        lock = self._open_locks.setdefault(key, asyncio.Lock())
        async with lock:
            await self._expire()
            now = self._clock()
            entry = self._pool.get(key)
            if entry is not None:
                entry.expires = now + self._cfg.session_ttl
                return entry.session
            try:
                account = await asyncio.to_thread(self._connect, creds)
            except Exception as e:
                # Don't keep a lock per wrong password.
                self._open_locks.pop(key, None)
                raise map_error(e, f"login as {creds.login}", login=True) from e
            session = EwsSession(self, key, account)
            log.info("logged in as %s (%s)", creds.login, session.email)
            if self._cfg.session_ttl > 0:
                self._pool[key] = _PoolEntry(session, now + self._cfg.session_ttl)
            else:
                self._open_locks.pop(key, None)
            return session

    async def evict(self, key: str) -> None:
        entry = self._pool.pop(key, None)
        self._open_locks.pop(key, None)
        if entry is not None:
            log.info("dropping session for %s", entry.session.email)
            await asyncio.to_thread(_close_account, entry.session.account)

    async def _expire(self) -> None:
        now = self._clock()
        for key in [k for k, e in self._pool.items() if e.expires <= now]:
            await self.evict(key)

    @property
    def pooled(self) -> int:
        """Number of pooled sessions (for tests and logs)."""
        return len(self._pool)

    async def close(self) -> None:
        for key in list(self._pool):
            await self.evict(key)


def _forget_protocol(config: Configuration) -> None:
    """Drop exchangelib's process-wide Protocol cache entry for these credentials."""
    try:
        protocol, _ = Protocol[config]
    except KeyError:
        return
    del Protocol[config]
    if not isinstance(protocol, Exception):
        protocol.close()


def _close_account(account: Account) -> None:
    try:
        _forget_protocol(account.protocol.config)
    except Exception:
        log.debug("closing EWS session failed", exc_info=True)


# Static check (ty) that the implementation matches the Protocols.
_backend: type[Backend] = EwsBackend
_session: type[MailSession] = EwsSession
