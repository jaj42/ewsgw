"""Server wiring: front ends + back end, shutdown, and the real process."""

from __future__ import annotations

import asyncio
import contextlib
import poplib
import signal
import smtplib
import socket
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest

from ewsgw.config import BackendConfig, Config, Pop3Config, SmtpConfig
from ewsgw.frontend.pop3 import Pop3Server
from ewsgw.frontend.smtp import SmtpServer
from ewsgw.server import Server
from tests.ews_stub import StubEws
from tests.fake_backend import FakeBackend, FakeSession

LOGIN, PASSWORD = "u1@WPROD", "pw"
MSG = b"Subject: hi\r\nTo: alice@example.org\r\n\r\nhello\r\n"


def make_config(*, pop3: bool = True, smtp: bool = True, smtp_port: int = 0) -> Config:
    return Config(
        backend=BackendConfig(url="https://mail.example.org/ews/Exchange.asmx"),
        pop3=Pop3Config(enabled=pop3, port=0),
        smtp=SmtpConfig(enabled=smtp, port=smtp_port),
    )


def pop3_count(port: int) -> int:
    c = poplib.POP3("127.0.0.1", port, timeout=10)
    c.user(LOGIN)
    c.pass_(PASSWORD)
    n, _ = c.stat()
    c.quit()
    return n


def smtp_send(port: int) -> None:
    with smtplib.SMTP("127.0.0.1", port, timeout=10) as c:
        c.login(LOGIN, PASSWORD)
        c.sendmail("me@example.org", ["alice@example.org"], MSG)


async def test_serves_both_and_closes_backend() -> None:
    backend = FakeBackend()
    box = backend.add_mailbox(LOGIN, PASSWORD)
    box.add("Subject: one\n\nbody\n")
    server = Server(make_config(), backend)
    await server.start()
    pop3, smtp = server.frontends
    assert await asyncio.to_thread(pop3_count, pop3.addresses[0][1]) == 1
    await asyncio.to_thread(smtp_send, smtp.addresses[0][1])
    assert len(box.sent) == 1
    assert not backend.closed
    await server.stop()
    assert backend.closed
    assert pop3.addresses == smtp.addresses == []


@pytest.mark.parametrize(
    ("pop3", "smtp", "cls"), [(True, False, Pop3Server), (False, True, SmtpServer)]
)
def test_disabled_frontend_is_not_created(pop3: bool, smtp: bool, cls: type) -> None:
    [frontend] = Server(make_config(pop3=pop3, smtp=smtp), FakeBackend()).frontends
    assert isinstance(frontend, cls)


async def test_bind_failure_stops_everything() -> None:
    backend = FakeBackend()
    with socket.create_server(("127.0.0.1", 0)) as busy:
        server = Server(make_config(smtp_port=busy.getsockname()[1]), backend)
        with pytest.raises(OSError, match="address already in use"):
            await server.start()
    assert all(f.addresses == [] for f in server.frontends)
    assert backend.closed


class SlowSend:
    """Makes `FakeSession.send` block until released."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        real = FakeSession.send

        async def send(
            session: FakeSession, mime: bytes, rcpt_to: Sequence[str], save_copy: bool
        ) -> None:
            self.started.set()
            await self.release.wait()
            await real(session, mime, rcpt_to, save_copy)

        monkeypatch.setattr(FakeSession, "send", send)


async def test_stop_waits_for_message_being_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    slow = SlowSend(monkeypatch)
    backend = FakeBackend()
    box = backend.add_mailbox(LOGIN, PASSWORD)
    server = Server(make_config(pop3=False), backend)
    await server.start()
    port = server.frontends[0].addresses[0][1]

    idle_reader, idle_writer = await asyncio.open_connection("127.0.0.1", port)
    await idle_reader.readline()

    def go() -> int:
        c = smtplib.SMTP("127.0.0.1", port, timeout=10)
        c.login(LOGIN, PASSWORD)
        c.mail("me@example.org")
        c.rcpt("alice@example.org")
        code, _ = c.data(MSG)
        c.close()
        return code

    client = asyncio.create_task(asyncio.to_thread(go))
    await asyncio.wait_for(slow.started.wait(), 5)
    stopping = asyncio.create_task(server.stop())
    # The idle connection is dropped at once, the busy one is not.
    with contextlib.suppress(ConnectionError):
        assert await asyncio.wait_for(idle_reader.read(), 5) == b""
    idle_writer.close()
    assert not stopping.done()
    assert not backend.closed

    slow.release.set()
    assert await client == 250
    await asyncio.wait_for(stopping, 5)
    assert len(box.sent) == 1
    assert backend.closed


async def test_stop_gives_up_after_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    slow = SlowSend(monkeypatch)
    backend = FakeBackend()
    backend.add_mailbox(LOGIN, PASSWORD)
    server = Server(make_config(pop3=False), backend)
    [smtp] = server.frontends
    assert isinstance(smtp, SmtpServer)
    smtp.stop_grace = 0.05
    await server.start()
    client = asyncio.create_task(asyncio.to_thread(smtp_send, smtp.addresses[0][1]))
    await asyncio.wait_for(slow.started.wait(), 5)
    await asyncio.wait_for(server.stop(), 5)
    with pytest.raises((smtplib.SMTPServerDisconnected, ConnectionError)):
        await client


# ---- the real process, against the EWS stub -------------------------------- #


def free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_process_end_to_end(tmp_path: Path, sig: signal.Signals) -> None:
    stub = StubEws()
    box = stub.add_mailbox(LOGIN, PASSWORD, "first.last@example.org")
    box.add(b"Subject: one\n\nbody\n")
    pop3, smtp = free_port(), free_port()
    with stub.running():
        config = tmp_path / "config.toml"
        config.write_text(
            f'[backend]\nurl = "{stub.url}"\nauth = "basic"\n'
            f"[pop3]\nport = {pop3}\n[smtp]\nport = {smtp}\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-m", "ewsgw.cli", "-c", str(config)],
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stderr is not None
            for line in proc.stderr:  # ends if the process dies
                if "ready" in line:
                    break
            assert pop3_count(pop3) == 1
            smtp_send(smtp)
            proc.send_signal(sig)
            _, err = proc.communicate(timeout=15)
        finally:
            proc.kill()
            proc.wait()
    assert proc.returncode == 0, err
    assert "Traceback" not in err
    assert PASSWORD not in err.split()
    assert len(box.sent) == 1
