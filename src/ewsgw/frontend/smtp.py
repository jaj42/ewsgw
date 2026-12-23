"""SMTP relay (RFC 5321, AUTH PLAIN/LOGIN from RFC 4954) on top of aiosmtpd.

Every accepted message is sent through the client's Exchange mailbox
(`MailSession.send`), with a copy in Sent Items if ``save_in_sent``.

* AUTH checks the credentials against Exchange: the back-end session opened at
  AUTH is kept on ``session.auth_data`` and used for every message of the
  connection.
* Without AUTH, a client may only send if ``require_auth = false`` or its
  address is in ``allow_unauthenticated_from``; it then sends as
  ``default_account``.
* A back-end failure while sending answers ``451`` so the client retries later.

aiosmtpd's ``SMTP`` protocol is served with ``loop.create_server`` on the
running loop (not its ``Controller``, which runs its own thread and loop).

TLS hooks: ``ssl`` wraps the listener (SMTPS), ``starttls`` enables STARTTLS.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import socket
import ssl as ssl_
from collections.abc import Generator
from dataclasses import dataclass
from typing import Any

from aiosmtpd.smtp import SMTP, AuthResult, Envelope, LoginPassword, Session

from ewsgw import __version__
from ewsgw.auth import CredentialResolver
from ewsgw.backend.base import AuthError, Backend, BackendError, MailSession
from ewsgw.config import SmtpConfig

__all__ = ["SmtpServer"]

log = logging.getLogger("ewsgw.smtp")

CODE_AUTH_REQUIRED = "530 5.7.0 Authentication required"
CODE_AUTH_INVALID = "535 5.7.8 Authentication credentials invalid"
CODE_AUTH_TEMPFAIL = "454 4.7.0 Temporary authentication failure"
CODE_SHUTDOWN = "421 4.3.2 Server is shutting down"
CODE_SEND_TEMPFAIL = "451 4.3.0 Exchange error, message not sent, try again later"


@dataclass(frozen=True)
class _Auth:
    """What a successful AUTH leaves on ``session.auth_data``."""

    login: str
    mail: MailSession

    def __repr__(self) -> str:
        return f"_Auth({self.login!r})"


def _decode(data: bytes) -> str:
    try:
        return data.decode()
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _peer_str(peer: Any) -> str:
    if isinstance(peer, tuple) and len(peer) >= 2:
        return f"{peer[0]}:{peer[1]}"
    return str(peer)


def _abort(proto: SMTP) -> None:
    if isinstance(proto.transport, asyncio.Transport):
        proto.transport.abort()


def _pass_through(
    server: SMTP, session: Session, envelope: Envelope, mechanism: str, auth_data: Any
) -> AuthResult:
    """aiosmtpd authenticators are synchronous; the real check is in `_GatewaySMTP`."""
    return AuthResult(success=True, auth_data=auth_data)


class _QuietSession(Session):
    """aiosmtpd sets the deprecated ``login_data`` on every AUTH, logging a warning each time."""

    @property
    def login_data(self) -> Any:
        return self._login_data

    @login_data.setter
    def login_data(self, value: Any) -> None:
        self._login_data = value


class _GatewaySMTP(SMTP):
    """One client connection.

    The built-in AUTH PLAIN/LOGIN parse the exchange and hand a `LoginPassword`
    to the (synchronous) authenticator. These overrides take that result and do
    the actual, asynchronous, check against Exchange.
    """

    def __init__(self, gateway: SmtpServer, **kwargs: Any) -> None:
        self.gateway = gateway
        super().__init__(_Handler(gateway), authenticator=_pass_through, **kwargs)

    def _create_session(self) -> Session:
        return _QuietSession(self.loop)

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.gateway._protocols.add(self)  # a set: the STARTTLS re-entry is harmless
        super().connection_made(transport)

    def connection_lost(self, error: Exception | None) -> None:
        self.gateway._protocols.discard(self)
        super().connection_lost(error)

    async def auth_PLAIN(self, _: Any, args: list[str]) -> AuthResult:
        return await self._verify(await super().auth_PLAIN(_, args))

    async def auth_LOGIN(self, _: Any, args: list[str]) -> AuthResult:
        return await self._verify(await super().auth_LOGIN(_, args))

    async def _verify(self, result: AuthResult) -> AuthResult:
        if not result.success or not isinstance(result.auth_data, LoginPassword):
            return result  # malformed exchange, already answered by aiosmtpd
        assert self.session is not None
        peer = _peer_str(self.session.peer)
        login = _decode(result.auth_data.login)
        password = _decode(result.auth_data.password)
        gw = self.gateway
        creds = gw.resolver.resolve(login, password)
        mail: MailSession | None = None
        if creds is not None:
            try:
                mail = await gw.backend.open(creds)
            except AuthError as e:
                log.debug("%s: %s", peer, e)
            except BackendError as e:
                log.warning("%s: %s: cannot open the mailbox: %s", peer, login, e)
                return AuthResult(success=False, handled=False, message=CODE_AUTH_TEMPFAIL)
        if mail is None:
            log.warning("%s: login failed for %r", peer, login)
            await asyncio.sleep(gw.auth_failure_delay)
            return AuthResult(success=False, handled=False, message=CODE_AUTH_INVALID)
        log.info("%s: %s logged in (%s)", peer, login, mail.email)
        return AuthResult(success=True, auth_data=_Auth(login, mail))


class _Handler:
    """aiosmtpd event handler: sender policy and delivery."""

    def __init__(self, gateway: SmtpServer) -> None:
        self.gateway = gateway

    async def handle_MAIL(
        self,
        server: SMTP,
        session: Session,
        envelope: Envelope,
        address: str,
        mail_options: list[str],
    ) -> str:
        if self.gateway.stopping:
            return CODE_SHUTDOWN
        if not session.authenticated and not self.gateway.may_relay(session.peer):
            log.info("%s: MAIL refused without AUTH", _peer_str(session.peer))
            return CODE_AUTH_REQUIRED
        envelope.mail_from = address
        envelope.mail_options.extend(mail_options)
        return "250 OK"

    async def handle_DATA(self, server: SMTP, session: Session, envelope: Envelope) -> str:
        with self.gateway.delivering(server):
            return await self._deliver(session, envelope)

    async def _deliver(self, session: Session, envelope: Envelope) -> str:
        gw = self.gateway
        peer = _peer_str(session.peer)
        raw = envelope.original_content
        assert raw is not None
        rcpt_to = list(envelope.rcpt_tos)
        try:
            if session.authenticated and isinstance(session.auth_data, _Auth):
                who, mail = session.auth_data.login, session.auth_data.mail
            else:
                who = gw.cfg.default_account
                assert who is not None  # checked by may_relay / config validation
                mail = await gw.backend.open(gw.resolver.for_account(who))
            await mail.send(raw, rcpt_to, gw.cfg.save_in_sent)
        except BackendError as e:
            log.warning("%s: message from <%s> not sent: %s", peer, envelope.mail_from, e)
            return CODE_SEND_TEMPFAIL
        log.info(
            "%s: %s sent %d octets from <%s> to %d recipients",
            peer,
            who,
            len(raw),
            envelope.mail_from,
            len(rcpt_to),
        )
        return "250 2.0.0 OK: message sent"

    async def handle_exception(self, error: Exception) -> str:
        log.error("SMTP session error", exc_info=error)
        return "421 4.3.0 Internal server error, closing connection"


class SmtpServer:
    """The SMTP front end. Implements `ewsgw.frontend.base.Frontend`."""

    name = "smtp"

    def __init__(
        self,
        cfg: SmtpConfig,
        backend: Backend,
        resolver: CredentialResolver,
        *,
        ssl: ssl_.SSLContext | None = None,
        starttls: ssl_.SSLContext | None = None,
        hostname: str | None = None,
        auth_failure_delay: float = 1.0,
        stop_grace: float = 30.0,
    ) -> None:
        self.cfg = cfg
        self.backend = backend
        self.resolver = resolver
        self.auth_failure_delay = auth_failure_delay
        self.stop_grace = stop_grace
        self.stopping = False
        # socket.getfqdn() (aiosmtpd's default) may block on DNS.
        self.hostname = hostname or socket.gethostname()
        self._ssl = ssl
        self._starttls = starttls
        self._server: asyncio.Server | None = None
        self._protocols: set[_GatewaySMTP] = set()
        self._delivering: set[SMTP] = set()
        self._no_delivery = asyncio.Event()  # set when _delivering is empty
        self._no_delivery.set()

    def _make_protocol(self) -> _GatewaySMTP:
        return _GatewaySMTP(
            self,
            hostname=self.hostname,
            ident=f"ewsgw {__version__} ESMTP",
            tls_context=self._starttls,
            timeout=self.cfg.idle_timeout,
            auth_required=False,  # enforced in handle_MAIL, to allow trusted relays
            auth_require_tls=self.cfg.auth_require_tls,
            loop=asyncio.get_running_loop(),
        )

    @contextlib.contextmanager
    def delivering(self, proto: SMTP) -> Generator[None, None, None]:
        """Marks a connection as busy sending, so that `stop` waits for it."""
        self._delivering.add(proto)
        self._no_delivery.clear()
        try:
            yield
        finally:
            self._delivering.discard(proto)
            if not self._delivering:
                self._no_delivery.set()

    async def start(self) -> None:
        self.stopping = False
        loop = asyncio.get_running_loop()
        self._server = await loop.create_server(
            self._make_protocol, self.cfg.listen, self.cfg.port, ssl=self._ssl
        )
        for host, port in self.addresses:
            log.info("SMTP listening on %s:%d", host, port)

    async def stop(self) -> None:
        """Close idle connections, and let messages being sent finish first.

        A send that has reached Exchange cannot be cancelled. Dropping the
        client before it gets its ``250`` would make it send the message again.
        """
        if self._server is None:
            return
        self.stopping = True
        self._server.close()
        for proto in self._protocols - self._delivering:
            _abort(proto)
        if self._delivering:
            log.info("waiting for %d message(s) being sent", len(self._delivering))
            try:
                await asyncio.wait_for(self._no_delivery.wait(), self.stop_grace)
            except TimeoutError:
                log.warning("%d message(s) still being sent, giving up", len(self._delivering))
        # The replies are written by now: aiosmtpd pushes them as soon as handle_DATA returns.
        for proto in list(self._protocols):
            _abort(proto)
        self._protocols.clear()
        await self._server.wait_closed()
        self._server = None

    @property
    def addresses(self) -> list[tuple[str, int]]:
        if self._server is None:
            return []
        return [s.getsockname()[:2] for s in self._server.sockets]

    def may_relay(self, peer: Any) -> bool:
        """Whether an unauthenticated client at ``peer`` may send (as default_account)."""
        if self.cfg.default_account is None:
            return False
        if not self.cfg.require_auth:
            return True
        if not (isinstance(peer, tuple) and peer):
            return False
        try:
            ip = ipaddress.ip_address(peer[0])
        except ValueError:
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return any(ip in net for net in self.cfg.allow_unauthenticated_from)
