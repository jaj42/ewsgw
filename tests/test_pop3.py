"""POP3 front end against FakeBackend, driven by stdlib poplib and raw sockets."""

from __future__ import annotations

import asyncio
import poplib
from collections.abc import AsyncIterator, Callable
from dataclasses import replace
from typing import Any, TypeVar

import pytest

from ewsgw.auth import CredentialResolver
from ewsgw.backend import MAX_UID_LENGTH, AuthError
from ewsgw.config import AccountConfig, Pop3Config, Secret
from ewsgw.frontend import Frontend
from ewsgw.frontend.pop3 import Pop3Server, dot_stuff, top_of
from tests.fake_backend import FakeBackend, FakeMailbox

LOGIN, PASSWORD = "user@WPROD", "hunter2"

MSG1 = "From: a@example.org\nSubject: one\n\nfirst line\nsecond line\nthird line\n"
MSG2 = "From: b@example.org\nSubject: dots\n\n.leading dot\n..two dots\n.\nend\n"

T = TypeVar("T")


class Env:
    def __init__(self, server: Pop3Server, backend: FakeBackend, box: FakeMailbox) -> None:
        self.server = server
        self.backend = backend
        self.box = box
        self.host, self.port = server.addresses[0]

    async def run(self, fn: Callable[..., T], *args: Any) -> T:
        return await asyncio.to_thread(fn, *args)

    def client(self, user: str = LOGIN, password: str = PASSWORD) -> poplib.POP3:
        c = poplib.POP3(self.host, self.port, timeout=5)
        c.user(user)
        c.pass_(password)
        return c

    async def raw(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        reader, writer = await asyncio.open_connection(self.host, self.port)
        assert (await reader.readline()).startswith(b"+OK")
        return reader, writer


async def make_env(
    cfg: Pop3Config | None = None, resolver: CredentialResolver | None = None
) -> tuple[Env, Pop3Server]:
    backend = FakeBackend()
    box = backend.add_mailbox(LOGIN, PASSWORD, "first.last@example.org")
    box.add(MSG1)
    box.add(MSG2)
    server = Pop3Server(
        cfg or Pop3Config(listen="127.0.0.1", port=0),
        backend,
        resolver or CredentialResolver("passthrough"),
        auth_failure_delay=0,
    )
    await server.start()
    return Env(server, backend, box), server


@pytest.fixture
async def env() -> AsyncIterator[Env]:
    e, server = await make_env()
    yield e
    await server.stop()


def lines(data: bytes) -> list[bytes]:
    return data.split(b"\r\n")


# ---- pure helpers -------------------------------------------------------- #


def test_dot_stuff() -> None:
    assert dot_stuff(b"") == b".\r\n"
    assert dot_stuff(b"a\nb") == b"a\r\nb\r\n.\r\n"
    assert dot_stuff(b".x\r\n.\r\nok\r\n") == b"..x\r\n..\r\nok\r\n.\r\n"


def test_top_of() -> None:
    msg = b"H: 1\r\nH: 2\r\n\r\nl1\r\nl2\r\nl3\r\n"
    assert top_of(msg, 0) == b"H: 1\r\nH: 2\r\n\r\n"
    assert top_of(msg, 2) == b"H: 1\r\nH: 2\r\n\r\nl1\r\nl2\r\n"
    assert top_of(msg, 99) == msg
    assert top_of(b"H: 1\r\n", 5) == b"H: 1\r\n"
    assert top_of(b"H: 1\r\n\r\n\r\n", 5) == b"H: 1\r\n\r\n\r\n"


async def test_implements_frontend(env: Env) -> None:
    assert isinstance(env.server, Frontend)


# ---- sessions ------------------------------------------------------------ #


async def test_full_session(env: Env) -> None:
    def session() -> None:
        c = env.client()
        assert c.stat() == (2, len(env.box.inbox[0].raw) + len(env.box.inbox[1].raw))
        _, listing, _ = c.list()
        assert listing == [b"1 %d" % len(env.box.inbox[0].raw), b"2 %d" % len(env.box.inbox[1].raw)]
        _, body, _ = c.retr(1)
        assert b"\r\n".join(body) + b"\r\n" == env.box.inbox[0].raw
        assert c.noop().startswith(b"+OK")
        assert c.quit().startswith(b"+OK")

    await env.run(session)
    assert len(env.box.inbox) == 2
    assert not env.box.trashed
    assert not any(m.is_read for m in env.box.inbox)


async def test_capa(env: Env) -> None:
    def capa() -> dict[str, list[str]]:
        c = poplib.POP3(env.host, env.port, timeout=5)
        caps = c.capa()
        c.quit()
        return caps

    caps = await env.run(capa)
    assert {"USER", "TOP", "UIDL", "PIPELINING", "RESP-CODES"} <= caps.keys()


async def test_uidl(env: Env) -> None:
    def uidl() -> tuple[list[bytes], bytes]:
        c = env.client()
        _, listing, _ = c.uidl()
        one = c.uidl(2)
        c.quit()
        return listing, one

    listing, one = await env.run(uidl)
    uids = [line.split()[1] for line in listing]
    assert len(uids) == 2
    assert len(set(uids)) == 2
    assert all(1 <= len(u) <= MAX_UID_LENGTH for u in uids)
    assert one == b"+OK 2 " + uids[1]


async def test_dot_stuffing_round_trip(env: Env) -> None:
    def retr() -> list[bytes]:
        c = env.client()
        _, body, _ = c.retr(2)
        c.quit()
        return body

    body = await env.run(retr)
    assert b"\r\n".join(body) + b"\r\n" == env.box.inbox[1].raw
    assert b".leading dot" in body
    assert b"." in body


async def test_top(env: Env) -> None:
    def top() -> tuple[list[bytes], list[bytes]]:
        c = env.client()
        _, two, _ = c.top(1, 2)
        _, zero, _ = c.top(1, 0)
        c.quit()
        return two, zero

    two, zero = await env.run(top)
    assert two == [b"From: a@example.org", b"Subject: one", b"", b"first line", b"second line"]
    assert zero == [b"From: a@example.org", b"Subject: one", b""]


async def test_dele_rset_keeps_messages(env: Env) -> None:
    def session() -> None:
        c = env.client()
        c.dele(1)
        assert c.stat()[0] == 1
        with pytest.raises(poplib.error_proto, match="no such message"):
            c.retr(1)
        c.rset()
        assert c.stat()[0] == 2
        c.quit()

    await env.run(session)
    assert len(env.box.inbox) == 2
    assert not env.box.trashed


async def test_dele_quit_trashes(env: Env) -> None:
    first = env.box.inbox[0]

    def session() -> None:
        c = env.client()
        c.dele(1)
        _, listing, _ = c.list()
        assert [line.split()[0] for line in listing] == [b"2"]
        _, uids, _ = c.uidl()
        assert [line.split()[0] for line in uids] == [b"2"]
        assert c.quit() == b"+OK bye, 1 messages deleted"

    await env.run(session)
    assert env.box.trashed == [first]
    assert len(env.box.inbox) == 1


async def test_dele_without_quit_keeps_messages(env: Env) -> None:
    reader, writer = await env.raw()
    for cmd in (f"USER {LOGIN}", f"PASS {PASSWORD}", "DELE 1"):
        writer.write(cmd.encode() + b"\r\n")
        assert (await reader.readline()).startswith(b"+OK")
    writer.close()
    await writer.wait_closed()
    await asyncio.sleep(0.05)
    assert not env.box.trashed
    # The mailbox lock is released, so a new session works.
    c = await env.run(env.client)
    await env.run(c.quit)


async def test_trash_failure_reports_error(env: Env) -> None:
    env.backend.fail("trash")

    def session() -> None:
        c = env.client()
        c.dele(1)
        with pytest.raises(poplib.error_proto, match="not removed"):
            c.quit()

    await env.run(session)
    assert len(env.box.inbox) == 2


async def test_bad_password(env: Env) -> None:
    with pytest.raises(poplib.error_proto, match=r"\[AUTH\]"):
        await env.run(env.client, LOGIN, "wrong")
    with pytest.raises(poplib.error_proto, match=r"\[AUTH\]"):
        await env.run(env.client, "nobody@WPROD", PASSWORD)
    assert not env.backend.opened


async def test_password_with_spaces() -> None:
    e, server = await make_env()
    try:
        e.backend.add_mailbox("spacey@WPROD", " a b ", "spacey@example.org")
        c = await e.run(e.client, "spacey@WPROD", " a b ")
        assert (await e.run(c.stat))[0] == 0
        await e.run(c.quit)
    finally:
        await server.stop()


async def test_backend_unavailable_at_login(env: Env) -> None:
    env.backend.fail("open")
    with pytest.raises(poplib.error_proto, match=r"SYS/TEMP"):
        await env.run(env.client)


async def test_list_inbox_failure(env: Env) -> None:
    env.backend.fail("list_inbox")
    with pytest.raises(poplib.error_proto, match=r"SYS/TEMP"):
        await env.run(env.client)
    env.backend._failures.clear()
    c = await env.run(env.client)  # lock was released
    await env.run(c.quit)


async def test_fetch_failure_keeps_session(env: Env) -> None:
    def session() -> None:
        c = env.client()
        env.backend.fail("fetch")
        with pytest.raises(poplib.error_proto, match=r"SYS/TEMP"):
            c.retr(1)
        env.backend._failures.clear()
        c.retr(1)
        c.quit()

    await env.run(session)


async def test_credentials_revoked_mid_session(env: Env) -> None:
    def session() -> None:
        c = env.client()
        env.backend.fail("fetch", AuthError("revoked"))
        with pytest.raises(poplib.error_proto, match="refused"):
            c.retr(1)
        c.quit()

    await env.run(session)


async def test_mailbox_lock(env: Env) -> None:
    first = await env.run(env.client)
    with pytest.raises(poplib.error_proto, match=r"\[IN-USE\]"):
        await env.run(env.client)
    await env.run(first.quit)
    second = await env.run(env.client)
    await env.run(second.quit)


async def test_mark_read_on_retr() -> None:
    e, server = await make_env(Pop3Config(listen="127.0.0.1", port=0, mark_read_on_retr=True))
    try:

        def session() -> None:
            c = e.client()
            c.top(1, 0)
            c.retr(2)
            c.quit()

        await e.run(session)
        assert [m.is_read for m in e.box.inbox] == [False, True]
    finally:
        await server.stop()


async def test_stored_account() -> None:
    account = AccountConfig(
        name="me",
        exchange_login=LOGIN,
        exchange_password=Secret(PASSWORD),
        local_password=Secret("local"),
    )
    e, server = await make_env(resolver=CredentialResolver("stored", [account]))
    try:
        c = await e.run(e.client, "me", "local")
        assert (await e.run(c.stat))[0] == 2
        await e.run(c.quit)
        assert e.backend.opened[0].login == LOGIN
        with pytest.raises(poplib.error_proto, match=r"\[AUTH\]"):
            await e.run(e.client, LOGIN, PASSWORD)
    finally:
        await server.stop()


# ---- protocol edge cases (raw socket) ------------------------------------ #


async def converse(env: Env, *cmds: str) -> list[bytes]:
    reader, writer = await env.raw()
    replies = []
    for cmd in cmds:
        writer.write(cmd.encode() + b"\r\n")
        replies.append((await reader.readline()).rstrip(b"\r\n"))
    writer.close()
    await writer.wait_closed()
    return replies


async def test_state_errors(env: Env) -> None:
    replies = await converse(
        env,
        "STAT",
        "PASS x",
        "FOO",
        "USER",
        f"user {LOGIN}",
        f"pass {PASSWORD}",
        "USER x",
        "RETR",
        "RETR abc",
        "RETR 0",
        "RETR 3",
        "TOP 1",
        "TOP 1 x",
        "DELE 2",
        "DELE 2",
        "LIST 2",
        "LIST 1",
    )
    assert replies == [
        b"-ERR command not valid in this state",
        b"-ERR send USER first",
        b"-ERR unknown command",
        b"-ERR expected a user name",
        b"+OK send PASS",
        b"+OK 2 messages",
        b"-ERR command not valid in this state",
        b"-ERR expected a message number",
        b"-ERR expected a message number",
        b"-ERR no such message: 0",
        b"-ERR no such message: 3",
        b"-ERR usage: TOP msg lines",
        b"-ERR usage: TOP msg lines",
        b"+OK message 2 deleted",
        b"-ERR no such message: 2",
        b"-ERR no such message: 2",
        b"+OK 1 %d" % len(env.box.inbox[0].raw),
    ]
    await asyncio.sleep(0.05)
    assert not env.box.trashed


async def test_pipelining(env: Env) -> None:
    reader, writer = await env.raw()
    writer.write(f"USER {LOGIN}\r\nPASS {PASSWORD}\r\nSTAT\r\nUIDL 1\r\nQUIT\r\n".encode())
    data = await reader.read()
    replies = [line for line in lines(data) if line]
    assert len(replies) == 5
    assert all(r.startswith(b"+OK") for r in replies)
    writer.close()


async def test_line_too_long(env: Env) -> None:
    reader, writer = await env.raw()
    writer.write(b"USER " + b"x" * 5000 + b"\r\n")
    assert await reader.readline() == b"-ERR line too long\r\n"
    assert await reader.read() == b""
    writer.close()


async def test_idle_timeout() -> None:
    e, server = await make_env(replace(Pop3Config(listen="127.0.0.1", port=0), idle_timeout=1))
    try:
        reader, writer = await e.raw()
        assert await asyncio.wait_for(reader.read(), 3) == b""
        writer.close()
    finally:
        await server.stop()


async def test_stop_closes_open_sessions() -> None:
    e, server = await make_env()
    reader, writer = await e.raw()
    writer.write(f"USER {LOGIN}\r\nPASS {PASSWORD}\r\nDELE 1\r\n".encode())
    for _ in range(3):
        assert (await reader.readline()).startswith(b"+OK")
    await asyncio.wait_for(server.stop(), 3)
    assert await reader.read() == b""
    assert not e.box.trashed
    assert server.addresses == []
    writer.close()
