"""SMTP front end against FakeBackend, driven by stdlib smtplib and raw sockets."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import smtplib
from collections.abc import AsyncIterator, Callable
from typing import Any, TypeVar

import pytest

from ewsgw.auth import CredentialResolver
from ewsgw.backend import AuthError, BackendError
from ewsgw.config import AccountConfig, Secret, SmtpConfig
from ewsgw.frontend import Frontend
from ewsgw.frontend.smtp import SmtpServer
from tests.fake_backend import FakeBackend, FakeMailbox

LOGIN, PASSWORD = "user@WPROD", "pass word"
RELAY_LOGIN, RELAY_PASSWORD = "relay@WPROD", "relay-pw"

MSG = (
    b"From: First Last <first.last@example.org>\r\n"
    b"To: alice@example.org\r\n"
    b"Subject: hello\r\n"
    b"\r\n"
    b"line one\r\n"
    b".leading dot\r\n"
)

T = TypeVar("T")


class Env:
    def __init__(
        self, server: SmtpServer, backend: FakeBackend, box: FakeMailbox, relay: FakeMailbox
    ) -> None:
        self.server = server
        self.backend = backend
        self.box = box
        self.relay = relay
        self.host, self.port = server.addresses[0]

    async def run(self, fn: Callable[..., T], *args: Any) -> T:
        return await asyncio.to_thread(fn, *args)

    def client(self, login: str | None = LOGIN, password: str = PASSWORD) -> smtplib.SMTP:
        c = smtplib.SMTP(self.host, self.port, timeout=5)
        c.ehlo("client.example.org")
        if login is not None:
            c.login(login, password)
        return c

    def send(self, c: smtplib.SMTP, rcpts: list[str], msg: bytes = MSG) -> dict[str, Any]:
        return c.sendmail("first.last@example.org", rcpts, msg)

    async def raw(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        reader, writer = await asyncio.open_connection(self.host, self.port)
        assert (await reader.readline()).startswith(b"220 ")
        return reader, writer


async def command(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, line: str) -> bytes:
    """Send one line, return the last line of the (possibly multi-line) reply."""
    writer.write(line.encode() + b"\r\n")
    await writer.drain()
    while True:
        reply = await asyncio.wait_for(reader.readline(), 5)
        if reply[3:4] != b"-":
            return reply


ACCOUNTS = (
    AccountConfig(
        name="relay",
        exchange_login=RELAY_LOGIN,
        exchange_password=Secret(RELAY_PASSWORD, "test"),
    ),
    AccountConfig(
        name="me",
        exchange_login=LOGIN,
        exchange_password=Secret(PASSWORD, "test"),
        local_password=Secret("local", "test"),
    ),
)


async def make_env(
    cfg: SmtpConfig | None = None, resolver: CredentialResolver | None = None
) -> tuple[Env, SmtpServer]:
    backend = FakeBackend()
    box = backend.add_mailbox(LOGIN, PASSWORD, "first.last@example.org")
    relay = backend.add_mailbox(RELAY_LOGIN, RELAY_PASSWORD, "relay@example.org")
    server = SmtpServer(
        cfg or SmtpConfig(listen="127.0.0.1", port=0),
        backend,
        resolver or CredentialResolver("passthrough", ACCOUNTS),
        hostname="gw.test",
        auth_failure_delay=0,
    )
    await server.start()
    return Env(server, backend, box, relay), server


@pytest.fixture
async def env() -> AsyncIterator[Env]:
    e, server = await make_env()
    yield e
    await server.stop()


def test_is_a_frontend() -> None:
    assert isinstance(
        SmtpServer(SmtpConfig(), FakeBackend(), CredentialResolver("stored")), Frontend
    )


# ---- AUTH ---------------------------------------------------------------- #


async def test_ehlo_advertises_auth(env: Env) -> None:
    def go() -> str:
        c = env.client(login=None)
        auth = c.esmtp_features["auth"]
        c.quit()
        return auth

    assert set((await env.run(go)).upper().split()) == {"PLAIN", "LOGIN"}


@pytest.mark.parametrize("mechanism", ["PLAIN", "LOGIN"])
async def test_auth_and_send(env: Env, mechanism: str) -> None:
    def go() -> dict[str, Any]:
        c = smtplib.SMTP(env.host, env.port, timeout=5)
        c.ehlo("client.example.org")
        c.user, c.password = LOGIN, PASSWORD
        code, _ = c.auth(mechanism, getattr(c, f"auth_{mechanism.lower()}"))
        assert code == 235
        refused = env.send(c, ["alice@example.org"])
        c.quit()
        return refused

    assert await env.run(go) == {}
    [sent] = env.box.sent
    assert sent.mime == MSG  # dot-unstuffed, CRLF, untouched
    assert sent.rcpt_to == ["alice@example.org"]
    assert sent.save_copy is True
    assert env.backend.opened[0].login == LOGIN


async def test_several_messages_one_login(env: Env) -> None:
    def go() -> None:
        c = env.client()
        env.send(c, ["alice@example.org"])
        env.send(c, ["alice@example.org"], MSG.replace(b"hello", b"again"))
        c.quit()

    await env.run(go)
    assert len(env.box.sent) == 2
    assert len(env.backend.opened) == 1
    assert b"again" in env.box.sent[1].mime


async def test_refused_without_auth(env: Env) -> None:
    def go() -> None:
        c = env.client(login=None)
        try:
            env.send(c, ["alice@example.org"])
        finally:
            c.quit()

    with pytest.raises(smtplib.SMTPSenderRefused) as exc:
        await env.run(go)
    assert exc.value.smtp_code == 530
    assert env.box.sent == []
    assert env.relay.sent == []


async def test_bad_password(env: Env) -> None:
    with pytest.raises(smtplib.SMTPAuthenticationError) as exc:
        await env.run(env.client, LOGIN, "wrong")
    assert exc.value.smtp_code == 535


async def test_backend_down_at_auth(env: Env) -> None:
    env.backend.fail("open")
    with pytest.raises(smtplib.SMTPAuthenticationError) as exc:
        await env.run(env.client)
    assert exc.value.smtp_code == 454


async def test_stored_account_login() -> None:
    e, server = await make_env(resolver=CredentialResolver("stored", ACCOUNTS))
    try:

        def go() -> None:
            c = e.client("me", "local")
            e.send(c, ["alice@example.org"])
            c.quit()

        await e.run(go)
        assert len(e.box.sent) == 1
        with pytest.raises(smtplib.SMTPAuthenticationError):
            await e.run(e.client, LOGIN, PASSWORD)  # passthrough is off
    finally:
        await server.stop()


async def test_auth_twice_and_malformed(env: Env) -> None:
    reader, writer = await env.raw()
    try:
        assert (await command(reader, writer, "EHLO x")).startswith(b"250 ")
        bad = base64.b64encode(b"no-nul-separators").decode()
        assert (await command(reader, writer, f"AUTH PLAIN {bad}")).startswith(b"501 ")
        good = base64.b64encode(f"\0{LOGIN}\0{PASSWORD}".encode()).decode()
        assert (await command(reader, writer, f"AUTH PLAIN {good}")).startswith(b"235 ")
        assert (await command(reader, writer, f"AUTH PLAIN {good}")).startswith(b"503 ")
        assert (await command(reader, writer, "QUIT")).startswith(b"221 ")
    finally:
        writer.close()


# ---- delivery ------------------------------------------------------------ #


async def test_bcc_added_for_hidden_recipients(env: Env) -> None:
    def go() -> None:
        c = env.client()
        env.send(c, ["alice@example.org", "hidden@example.org"])
        c.quit()

    await env.run(go)
    [sent] = env.box.sent
    assert sent.rcpt_to == ["alice@example.org", "hidden@example.org"]
    head, _, body = sent.mime.partition(b"\r\n\r\n")
    assert head.endswith(b"\r\nBcc: hidden@example.org")
    assert body == MSG.partition(b"\r\n\r\n")[2]


async def test_save_in_sent_false() -> None:
    e, server = await make_env(SmtpConfig(listen="127.0.0.1", port=0, save_in_sent=False))
    try:

        def go() -> None:
            c = e.client()
            e.send(c, ["alice@example.org"])
            c.quit()

        await e.run(go)
        assert e.box.sent[0].save_copy is False
    finally:
        await server.stop()


@pytest.mark.parametrize("exc", [BackendError("boom"), AuthError("expired")])
async def test_backend_error_gives_451(env: Env, exc: BackendError) -> None:
    env.backend.fail("send", exc)

    def go() -> None:
        c = env.client()
        try:
            env.send(c, ["alice@example.org"])
        finally:
            c.quit()

    with pytest.raises(smtplib.SMTPDataError) as e:
        await env.run(go)
    assert e.value.smtp_code == 451
    assert env.box.sent == []


async def test_session_goes_on_after_451(env: Env) -> None:
    def go() -> None:
        c = env.client()
        env.backend.fail("send")
        with pytest.raises(smtplib.SMTPDataError):
            env.send(c, ["alice@example.org"])
        env.backend._failures.clear()
        env.send(c, ["alice@example.org"])
        c.quit()

    await env.run(go)
    assert len(env.box.sent) == 1


# ---- unauthenticated relaying -------------------------------------------- #


def relay_cfg(**kw: Any) -> SmtpConfig:
    return SmtpConfig(listen="127.0.0.1", port=0, default_account="relay", **kw)


@pytest.mark.parametrize(
    "cfg",
    [
        relay_cfg(allow_unauthenticated_from=(ipaddress.ip_network("127.0.0.0/8"),)),
        relay_cfg(require_auth=False),
    ],
    ids=["trusted-network", "no-auth-required"],
)
async def test_unauthenticated_relay_uses_default_account(cfg: SmtpConfig) -> None:
    e, server = await make_env(cfg)
    try:

        def go() -> None:
            c = e.client(login=None)
            e.send(c, ["alice@example.org"])
            c.quit()

        await e.run(go)
        assert len(e.relay.sent) == 1
        assert e.box.sent == []
        assert e.backend.opened[0].login == RELAY_LOGIN
    finally:
        await server.stop()


async def test_untrusted_network_still_needs_auth() -> None:
    cfg = relay_cfg(allow_unauthenticated_from=(ipaddress.ip_network("10.0.0.0/8"),))
    e, server = await make_env(cfg)
    try:

        def go() -> None:
            c = e.client(login=None)
            try:
                e.send(c, ["alice@example.org"])
            finally:
                c.quit()

        with pytest.raises(smtplib.SMTPSenderRefused):
            await e.run(go)

        # Authenticated clients send as themselves, even from a trusted network.
        def go_auth() -> None:
            c = e.client()
            e.send(c, ["alice@example.org"])
            c.quit()

        await e.run(go_auth)
        assert len(e.box.sent) == 1
        assert e.relay.sent == []
    finally:
        await server.stop()


def test_may_relay_ipv4_mapped() -> None:
    server = SmtpServer(
        relay_cfg(allow_unauthenticated_from=(ipaddress.ip_network("127.0.0.1/32"),)),
        FakeBackend(),
        CredentialResolver("passthrough"),
    )
    assert server.may_relay(("::ffff:127.0.0.1", 25, 0, 0))
    assert server.may_relay(("127.0.0.1", 25))
    assert not server.may_relay(("127.0.0.2", 25))
    assert not server.may_relay("/run/socket")


# ---- lifecycle ----------------------------------------------------------- #


async def test_stop_closes_open_connections() -> None:
    e, server = await make_env()
    reader, writer = await e.raw()
    await server.stop()
    assert await asyncio.wait_for(reader.read(), 5) == b""
    assert server.addresses == []
    writer.close()
    await server.stop()  # idempotent


async def test_idle_timeout() -> None:
    e, server = await make_env(SmtpConfig(listen="127.0.0.1", port=0, idle_timeout=1))
    try:
        reader, writer = await e.raw()
        # aiosmtpd closes the connection without a reply.
        assert await asyncio.wait_for(reader.read(), 5) == b""
        writer.close()
    finally:
        await server.stop()
