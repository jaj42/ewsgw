"""EWS back end: real exchangelib against the stub server in `ews_stub`.

See `ews_stub` for what this can and cannot prove without a live Exchange.
"""

from __future__ import annotations

import base64
import logging
from collections.abc import Iterator
from pathlib import Path

import pytest
from exchangelib.errors import ErrorInternalServerError, ErrorNonExistentMailbox, UnauthorizedError

from ewsgw.backend import (
    MAX_UID_LENGTH,
    AuthError,
    BackendError,
    ExchangeCredentials,
    create_backend,
)
from ewsgw.backend.ews import (
    EwsBackend,
    map_error,
    normalize_crlf,
    pick_mailbox,
    resolve_query,
)
from ewsgw.cli import EXIT_ERROR, EXIT_OK, main
from ewsgw.config import BackendConfig, Secret
from tests.ews_stub import StubEws, StubMailbox

T = "{http://schemas.microsoft.com/exchange/services/2006/types}"
M = "{http://schemas.microsoft.com/exchange/services/2006/messages}"


@pytest.fixture
def stub() -> Iterator[StubEws]:
    s = StubEws()
    with s.running():
        yield s


@pytest.fixture
def mailbox(stub: StubEws) -> StubMailbox:
    mb = stub.add_mailbox("u1@WPROD", "pw", "first.last@example.org")
    mb.add(b"Subject: one\nFrom: a@example.org\n\nbody\n.dot line\n")
    mb.add(b"Subject: two\r\n\r\nsecond\r\n")
    return mb


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def make_backend(stub: StubEws, *, ttl: int = 1800, clock: Clock | None = None) -> EwsBackend:
    cfg = BackendConfig(url=stub.url, auth="basic", session_ttl=ttl, timeout=10)
    return EwsBackend(cfg, clock=clock or Clock())


def creds(login: str = "u1@WPROD", password: str = "pw", email: str | None = None):
    return ExchangeCredentials(login, Secret(password), email)


# --- login, address resolution, pool -----------------------------------------


async def test_login_resolves_address(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    assert session.email == "first.last@example.org"
    # "userid@WPROD" is searched as "userid", like davmail does.
    entry = stub.last("ResolveNames").find(f"{M}UnresolvedEntry")
    assert entry is not None
    assert entry.text == "u1"
    # The mailbox is named explicitly in folder requests.
    box = stub.last("GetFolder").find(f".//{T}Mailbox/{T}EmailAddress")
    assert box is not None
    assert box.text == "first.last@example.org"
    await backend.close()


async def test_session_is_pooled(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    s1 = await backend.open(creds())
    n = len(stub.calls)
    s2 = await backend.open(creds())
    assert s2 is s1
    assert len(stub.calls) == n  # no request at all
    assert backend.pooled == 1
    await backend.close()
    assert backend.pooled == 0


async def test_configured_email_skips_resolve(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds(email="first.last@example.org"))
    assert session.email == "first.last@example.org"
    assert stub.count("ResolveNames") == 0
    await backend.close()


async def test_wrong_password(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    with pytest.raises(AuthError):
        await backend.open(creds(password="nope"))
    assert backend.pooled == 0
    # A failed login leaves nothing behind: the right password still works.
    session = await backend.open(creds())
    assert session.email == "first.last@example.org"
    await backend.close()


async def test_unknown_mailbox_is_auth_error(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    with pytest.raises(AuthError):
        await backend.open(creds(email="someone.else@example.org"))
    await backend.close()


async def test_unresolvable_login(stub: StubEws) -> None:
    stub.add_mailbox("ghost@WPROD", "pw", "ghost@example.org")
    stub.directory["ghost"] = []
    backend = make_backend(stub)
    with pytest.raises(AuthError, match="set 'email'"):
        await backend.open(creds("ghost@WPROD"))
    await backend.close()


async def test_ambiguous_login(stub: StubEws) -> None:
    stub.add_mailbox("jd@WPROD", "pw", "jd.one@example.org")
    stub.directory["jd"] = ["jd.one@example.org", "jd.two@example.org"]
    backend = make_backend(stub)
    with pytest.raises(AuthError, match="ambiguous"):
        await backend.open(creds("jd@WPROD"))
    # An exact local-part match wins over prefix matches.
    stub.directory["jd"] = ["jdoe@example.org", "jd@example.org"]
    stub.mailboxes["jd@WPROD"].email = "jd@example.org"
    session = await backend.open(creds("jd@WPROD"))
    assert session.email == "jd@example.org"
    await backend.close()


async def test_ttl_expiry_and_address_cache(stub: StubEws, mailbox: StubMailbox) -> None:
    clock = Clock()
    backend = make_backend(stub, ttl=60, clock=clock)
    s1 = await backend.open(creds())
    clock.now += 30
    assert await backend.open(creds()) is s1  # sliding: refreshed to now + 60
    clock.now += 59
    assert await backend.open(creds()) is s1
    clock.now += 61
    folders = stub.count("GetFolder")
    s2 = await backend.open(creds())
    assert s2 is not s1
    assert stub.count("GetFolder") > folders  # logged in again
    assert stub.count("ResolveNames") == 1  # the address is remembered
    await backend.close()


async def test_ttl_zero_disables_pool(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub, ttl=0)
    s1 = await backend.open(creds())
    s2 = await backend.open(creds())
    assert s1 is not s2
    assert backend.pooled == 0
    await backend.close()


async def test_auth_error_evicts(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    mailbox.password = "changed"
    with pytest.raises(AuthError):
        await session.list_inbox()
    assert backend.pooled == 0
    await backend.close()


async def test_server_error_is_temporary(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    stub.fail_ops["FindItem"] = "ErrorInternalServerError"
    with pytest.raises(BackendError) as exc:
        await session.list_inbox()
    assert not isinstance(exc.value, AuthError)
    assert backend.pooled == 1  # not an auth problem: keep the session
    stub.http_status = 500
    with pytest.raises(BackendError) as exc:
        await session.list_inbox()
    assert not isinstance(exc.value, AuthError)
    await backend.close()


async def test_unreachable_server() -> None:
    cfg = BackendConfig(url="http://127.0.0.1:9/EWS/Exchange.asmx", auth="basic", timeout=5)
    backend = EwsBackend(cfg)
    with pytest.raises(BackendError) as exc:
        await backend.open(creds())
    assert not isinstance(exc.value, AuthError)
    await backend.close()


# --- mailbox operations --------------------------------------------------------


async def test_list_and_fetch(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    refs = await session.list_inbox()
    assert len(refs) == 2
    assert all(len(r.uid) <= MAX_UID_LENGTH for r in refs)
    assert len({r.uid for r in refs}) == 2
    # Oldest first: exchangelib sends a sort on DateTimeReceived.
    sort = stub.last("FindItem").find(f"{M}SortOrder/{T}FieldOrder")
    assert sort is not None
    assert sort.get("Order") == "Ascending"
    field = sort.find(f"{T}FieldURI")
    assert field is not None
    assert field.get("FieldURI") == "item:DateTimeReceived"
    # UIDs are stable across sessions.
    assert [r.uid for r in await session.list_inbox()] == [r.uid for r in refs]

    raw = await session.fetch(refs[0])
    assert raw == b"Subject: one\r\nFrom: a@example.org\r\n\r\nbody\r\n.dot line\r\n"
    assert await session.fetch(refs[1]) == b"Subject: two\r\n\r\nsecond\r\n"
    await backend.close()


async def test_list_pages(stub: StubEws, mailbox: StubMailbox) -> None:
    for i in range(250):
        mailbox.add(f"Subject: {i}\r\n\r\n.\r\n".encode())
    backend = make_backend(stub)
    session = await backend.open(creds())
    refs = await session.list_inbox()
    assert len(refs) == 252
    assert stub.count("FindItem") > 1
    await backend.close()


async def test_fetch_missing(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    refs = await session.list_inbox()
    mailbox.inbox.clear()
    with pytest.raises(BackendError, match="no longer exists"):
        await session.fetch(refs[0])
    await backend.close()


async def test_mark_read_then_trash(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    refs = await session.list_inbox()
    await session.mark_read(refs[:1])
    assert mailbox.inbox[0].is_read
    assert not mailbox.inbox[1].is_read

    await session.trash(refs)
    assert mailbox.inbox == []
    assert len(mailbox.trash) == 2
    req = stub.last("DeleteItem")
    assert req.get("DeleteType") == "MoveToDeletedItems"
    # The changekey returned by UpdateItem is used afterwards.
    keys = [i.get("ChangeKey") for i in req.iter(f"{T}ItemId")]
    assert keys == ["CK1", "CK0"]
    await backend.close()


async def test_empty_sequences_do_nothing(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    n = len(stub.calls)
    await session.mark_read([])
    await session.trash([])
    assert len(stub.calls) == n
    await backend.close()


async def test_trash_already_gone(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    refs = await session.list_inbox()
    mailbox.inbox.pop(0)  # deleted by another client
    await session.trash(refs)  # no error
    assert mailbox.inbox == []
    await backend.close()


async def test_trash_failure(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    refs = await session.list_inbox()
    stub.fail_ops["DeleteItem"] = "ErrorInternalServerError"
    with pytest.raises(BackendError):
        await session.trash(refs)
    await backend.close()


async def test_send_and_save(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    mime = b"From: first.last@example.org\r\nTo: x@example.org\r\nSubject: hi\r\n\r\nhello\r\n"
    await session.send(mime, ["x@example.org", "hidden@example.org"], True)
    (sent,) = mailbox.sent
    assert sent.disposition == "SendAndSaveCopy"
    assert sent.saved_folder == "sentitems"  # DistinguishedFolderId, as EWS expects
    assert sent.mime == (
        b"From: first.last@example.org\r\nTo: x@example.org\r\nSubject: hi\r\n"
        b"Bcc: hidden@example.org\r\n\r\nhello\r\n"
    )
    await backend.close()


async def test_send_without_copy(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    mime = b"From: first.last@example.org\r\nTo: x@example.org\r\n\r\nhello\r\n"
    await session.send(mime, ["x@example.org"], False)
    (sent,) = mailbox.sent
    assert sent.disposition == "SendOnly"
    assert sent.saved_folder is None
    assert sent.mime == mime  # untouched
    await backend.close()


async def test_send_failure(stub: StubEws, mailbox: StubMailbox) -> None:
    backend = make_backend(stub)
    session = await backend.open(creds())
    stub.fail_ops["CreateItem"] = "ErrorInternalServerError"
    with pytest.raises(BackendError):
        await session.send(b"To: x@example.org\r\n\r\nx\r\n", ["x@example.org"], True)
    await backend.close()


# --- helpers ------------------------------------------------------------------


def test_normalize_crlf() -> None:
    assert normalize_crlf(b"a\nb\r\nc\rd\r\n") == b"a\r\nb\r\nc\r\nd\r\n"
    assert normalize_crlf(b"") == b""


@pytest.mark.parametrize(
    ("login", "query"),
    [
        ("userid@WPROD", "userid"),
        ("WPROD\\userid", "userid"),
        ("first.last@aphp.fr", "first.last@aphp.fr"),
        ("userid", "userid"),
    ],
)
def test_resolve_query(login: str, query: str) -> None:
    assert resolve_query(login) == query


def test_pick_mailbox_ignores_non_mailboxes() -> None:
    from exchangelib.properties import Mailbox

    results = [
        Mailbox(email_address="list@example.org", routing_type="SMTP", mailbox_type="PublicDL"),
        Mailbox(email_address="me@example.org", routing_type="SMTP", mailbox_type="Mailbox"),
        ErrorInternalServerError("x"),
    ]
    assert pick_mailbox("me", results) == "me@example.org"


def test_map_error() -> None:
    assert isinstance(map_error(UnauthorizedError("x"), "op"), AuthError)
    assert isinstance(map_error(ErrorNonExistentMailbox("x"), "op"), AuthError)
    err = map_error(ErrorInternalServerError("x"), "op")
    assert type(err) is BackendError
    assert type(map_error(ConnectionRefusedError(), "op")) is BackendError
    original = BackendError("mine")
    assert map_error(original, "op") is original


def test_registry() -> None:
    backend = create_backend(BackendConfig(url="https://mail.example.org/ews/Exchange.asmx"))
    assert isinstance(backend, EwsBackend)


# --- ewsgw --check ------------------------------------------------------------


def write_config(tmp_path: Path, url: str, accounts: str = "") -> Path:
    path = tmp_path / "config.toml"
    path.write_text(f'[backend]\nurl = "{url}"\nauth = "basic"\ntimeout = 10\n{accounts}')
    return path


ACCOUNT = """
[[account]]
name = "me"
exchange_login = "u1@WPROD"
exchange_password = "{pw}"
"""


def test_check_logs_in(
    tmp_path: Path, stub: StubEws, mailbox: StubMailbox, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_config(tmp_path, stub.url, ACCOUNT.format(pw="pw"))
    assert main(["-c", str(path), "--check"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "login:   'me' (u1@WPROD) -> first.last@example.org (2 message(s) in inbox)" in out


def test_check_debug_log(
    tmp_path: Path, stub: StubEws, mailbox: StubMailbox, capsys: pytest.CaptureFixture[str]
) -> None:
    """DEBUG shows what exchangelib detected, but no password or message XML."""
    path = write_config(tmp_path, stub.url, ACCOUNT.format(pw="pw"))
    assert main(["-c", str(path), "--check", "--log-level", "DEBUG"]) == EXIT_OK
    err = capsys.readouterr().err
    assert "Asking server for version info" in err
    assert "Authorization" not in err
    assert base64.b64encode(b"u1@WPROD:pw").decode() not in err
    assert "Envelope" not in err
    # NTLM tokens and header dumps stay off.
    assert not logging.getLogger("spnego._ntlm").isEnabledFor(logging.DEBUG)
    assert not logging.getLogger("exchangelib.util.xml").isEnabledFor(logging.DEBUG)


def test_check_login_refused(
    tmp_path: Path, stub: StubEws, mailbox: StubMailbox, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_config(tmp_path, stub.url, ACCOUNT.format(pw="wrong"))
    assert main(["-c", str(path), "--check"]) == EXIT_ERROR
    out = capsys.readouterr().out
    assert "'me' (u1@WPROD): refused" in out
    assert "wrong" not in out


def test_check_user_prompt(
    tmp_path: Path,
    stub: StubEws,
    mailbox: StubMailbox,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("getpass.getpass", lambda prompt: "pw")
    path = write_config(tmp_path, stub.url)
    assert main(["-c", str(path), "--check", "--user", "u1@WPROD"]) == EXIT_OK
    assert "u1@WPROD -> first.last@example.org" in capsys.readouterr().out


def test_check_nothing_to_test(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write_config(tmp_path, "http://127.0.0.1:9/EWS/Exchange.asmx")
    assert main(["-c", str(path), "--check"]) == EXIT_OK
    assert "use --user LOGIN" in capsys.readouterr().out


def test_tls_settings(tmp_path: Path) -> None:
    from exchangelib.protocol import BaseProtocol, NoVerifyHTTPAdapter
    from requests.adapters import HTTPAdapter

    url = "https://mail.example.org/ews/Exchange.asmx"
    EwsBackend(BackendConfig(url=url, verify_tls=False, timeout=42))
    assert BaseProtocol.HTTP_ADAPTER_CLS is NoVerifyHTTPAdapter
    assert BaseProtocol.TIMEOUT == 42
    ca = tmp_path / "ca.pem"
    ca.write_text("")
    EwsBackend(BackendConfig(url=url, ca_file=ca))
    assert BaseProtocol.HTTP_ADAPTER_CLS.__name__ == "CaFileHTTPAdapter"
    EwsBackend(BackendConfig(url=url))
    assert BaseProtocol.HTTP_ADAPTER_CLS is HTTPAdapter
    assert BaseProtocol.USERAGENT.startswith("ewsgw/")


async def test_concurrent_logins_share_one(stub: StubEws, mailbox: StubMailbox) -> None:
    import asyncio

    backend = make_backend(stub)
    sessions = await asyncio.gather(*(backend.open(creds()) for _ in range(5)))
    assert all(s is sessions[0] for s in sessions)
    assert stub.count("ResolveNames") == 1
    await backend.close()
