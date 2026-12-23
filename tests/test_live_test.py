"""`contrib/live_test.py`, run as a real process against the gateway with `FakeBackend`."""

from __future__ import annotations

import asyncio
import re
import sys
from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
import pytest_asyncio

from ewsgw.backend import BackendError
from ewsgw.config import (
    AccountConfig,
    AuthConfig,
    BackendConfig,
    Config,
    Pop3Config,
    Secret,
    SmtpConfig,
)
from ewsgw.server import Server
from tests.fake_backend import FakeBackend, FakeMailbox

SCRIPT = Path(__file__).parent.parent / "contrib" / "live_test.py"
LOGIN, PASSWORD = "u1@WPROD", "pässword with spaces"
EMAIL = "first.last@example.org"


class Gateway:
    def __init__(self, tmp_path: Path) -> None:
        self.backend = FakeBackend()
        self.box: FakeMailbox = self.backend.add_mailbox(LOGIN, PASSWORD, EMAIL)
        self.backend.mailboxes[EMAIL] = self.box
        self.config = tmp_path / "config.toml"
        account = AccountConfig(
            name="me",
            exchange_login=LOGIN,
            exchange_password=Secret(PASSWORD),
            local_password=Secret("local"),
            email=EMAIL,
        )
        cfg = Config(
            backend=BackendConfig(url="https://mail.example.org/ews/Exchange.asmx"),
            pop3=Pop3Config(port=0),
            smtp=SmtpConfig(port=0),
            auth=AuthConfig(mode="both"),
            accounts=(account,),
        )
        self.server = Server(cfg, self.backend)
        for frontend in self.server.frontends:
            vars(frontend)["auth_failure_delay"] = 0

    def write_config(self, pop3_extra: str = "", smtp_extra: str = "") -> None:
        pop3, smtp = (f.addresses[0][1] for f in self.server.frontends)
        self.config.write_text(
            f"[pop3]\nport = {pop3}\n{pop3_extra}\n[smtp]\nport = {smtp}\n{smtp_extra}\n"
            f'[[account]]\nname = "me"\nemail = "{EMAIL}"\n'
        )

    async def run(self, stdin: str, *args: str) -> tuple[int, str]:
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-X",
            "utf8",
            str(SCRIPT),
            "-c",
            str(self.config),
            "--timeout",
            "10",
            *args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(stdin.encode()), 30)
        assert proc.returncode is not None
        text = out.decode()
        assert "Traceback" not in text
        assert PASSWORD not in text
        return proc.returncode, text


@pytest_asyncio.fixture
async def gw(tmp_path: Path) -> AsyncGenerator[Gateway]:
    gateway = Gateway(tmp_path)
    await gateway.server.start()
    gateway.write_config()
    yield gateway
    await gateway.server.stop()


def assert_untouched(gw: Gateway, messages: int) -> None:
    assert len(gw.box.inbox) == messages
    assert not gw.box.trashed
    assert not any(m.is_read for m in gw.box.inbox)


async def test_all_login_forms(gw: Gateway) -> None:
    gw.box.add("Subject: old\n\nx\n")
    # Longer than poplib accepts, and with a line to dot-stuff.
    gw.box.add("Subject: secret topic\nTo: me\n\n.dot\n" + "y" * 5000 + "\n")
    stdin = f"# comment\n\n{LOGIN}\t{PASSWORD}\n{EMAIL} {PASSWORD}\nme\tlocal\n"
    code, out = await gw.run(stdin, "--retr")
    assert code == 0, out
    assert "0 failed, 0 skipped" in out
    for login in (LOGIN, EMAIL, "me"):
        assert f"== {login}\n" in out
    assert out.count("PASS  pop3 RETR 2") == 3
    size = len(gw.box.inbox[1].raw)
    assert f"{size} octets, LIST says {size} " in out
    assert "secret topic" not in out
    assert not gw.box.sent
    assert_untouched(gw, 2)


async def test_retr_skipped_when_it_marks_read(gw: Gateway) -> None:
    gw.box.add("Subject: one\n\nx\n")
    gw.write_config("mark_read_on_retr = true")
    code, out = await gw.run(f"{LOGIN}\t{PASSWORD}\n", "--retr")
    assert code == 0, out
    assert re.search(r"SKIP  pop3 RETR 1 .*mark_read_on_retr", out)


async def test_empty_inbox(gw: Gateway) -> None:
    code, out = await gw.run(f"{LOGIN}\t{PASSWORD}\n", "--retr")
    assert code == 0, out
    assert out.count("the inbox is empty") == 2


async def test_send_self_once_per_address(gw: Gateway) -> None:
    code, out = await gw.run(f"me\tlocal\n{EMAIL}\t{PASSWORD}\n", "--send-self")
    assert code == 0, out
    [sent] = gw.box.sent
    assert sent.rcpt_to == [EMAIL]
    assert f"already sent to {EMAIL}" in out
    match = re.search(r"'(ewsgw live test \w+)' in the inbox and Sent Items", out)
    assert match is not None
    assert f"Subject: {match[1]}\r\n".encode() in sent.mime


async def test_send_self_needs_an_address(gw: Gateway) -> None:
    stdin = f"{LOGIN}\t{PASSWORD}\n"
    code, out = await gw.run(stdin, "--send-self")
    assert code == 1
    assert "give it with --address" in out
    assert not gw.box.sent
    code, out = await gw.run(stdin, "--send-self", "--address", EMAIL)
    assert code == 0, out
    assert len(gw.box.sent) == 1


async def test_refused_login_is_tried_once(gw: Gateway) -> None:
    code, out = await gw.run(f"{LOGIN}\tnope\nme\tlocal\n", "--negative")
    assert code == 1
    refused, accepted = out.split("== me\n")
    assert refused.count("FAIL") == 1
    assert "535 5.7.8" in refused
    assert "wrong password" not in refused
    assert "nope" not in out
    assert "FAIL" not in accepted
    assert re.search(r"PASS  smtp wrong password .*535 5\.7\.8", accepted)
    assert re.search(r"PASS  pop3 wrong password .*-ERR \[AUTH\]", accepted)


async def test_exchange_down(gw: Gateway) -> None:
    gw.backend.fail("open", BackendError("down"))
    code, out = await gw.run(f"{LOGIN}\t{PASSWORD}\n")
    assert code == 1
    assert re.search(r"FAIL  smtp AUTH PLAIN .*454 4\.7\.0", out)
    assert re.search(r"FAIL  pop3 USER/PASS .*\[SYS/TEMP\]", out)


async def test_fetch_failure(gw: Gateway) -> None:
    gw.box.add("Subject: one\n\nx\n")
    gw.backend.fail("fetch")
    code, out = await gw.run(f"{LOGIN}\t{PASSWORD}\n")
    assert code == 1
    assert "FAIL  pop3 TOP 1 0" in out
    assert "PASS  pop3 RSET, QUIT" in out


async def test_disabled_listener_and_override(gw: Gateway) -> None:
    gw.write_config("enabled = false", "listen = '0.0.0.0'")
    stdin = f"{LOGIN}\t{PASSWORD}\n"
    code, out = await gw.run(stdin)
    assert code == 0, out
    assert "pop3" not in out
    port = gw.server.frontends[0].addresses[0][1]
    code, out = await gw.run(stdin, "--pop3", f"127.0.0.1:{port}", "--smtp", "127.0.0.1:1")
    assert code == 1
    assert "PASS  pop3 USER/PASS" in out
    assert "FAIL  smtp connect" in out


@pytest.mark.parametrize(
    ("stdin", "message"),
    [("", "no logins given"), ("# x\n\nhunter2\n", "line 3: expected LOGIN<TAB>PASSWORD")],
)
async def test_bad_input(gw: Gateway, stdin: str, message: str) -> None:
    code, out = await gw.run(stdin)
    assert code == 2
    assert message in out
    assert "hunter2" not in out


async def test_bad_config(gw: Gateway) -> None:
    gw.config.write_text("pop3 = 3\n")
    code, out = await gw.run("a\tb\n")
    assert code == 2
    assert "invalid config" in out
    gw.config.unlink()
    code, out = await gw.run("a\tb\n")
    assert code == 2
    assert "No such file" in out
