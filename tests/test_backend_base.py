from __future__ import annotations

import pytest

from ewsgw.backend import (
    MAX_UID_LENGTH,
    AuthError,
    Backend,
    BackendError,
    ExchangeCredentials,
    MailSession,
    MessageRef,
    stable_uid,
)
from ewsgw.config import Secret
from tests.fake_backend import FakeBackend


def creds(login: str = "user@WPROD", password: str = "hunter2") -> ExchangeCredentials:
    return ExchangeCredentials(login, Secret(password))


def test_stable_uid_is_rfc1939_compliant() -> None:
    uid = stable_uid("AAMkAG" + "x" * 200)
    assert 1 <= len(uid) <= MAX_UID_LENGTH
    assert all(0x21 <= ord(c) <= 0x7E for c in uid)
    assert uid == stable_uid("AAMkAG" + "x" * 200)
    assert uid != stable_uid("AAMkAG" + "y" * 200)


def test_fingerprint_depends_on_password_but_repr_hides_it() -> None:
    a, b = creds(password="s3cr3t-one"), creds(password="two")
    assert a.fingerprint() != b.fingerprint()
    assert a.fingerprint() == creds(password="s3cr3t-one").fingerprint()
    assert creds(login="other").fingerprint() != a.fingerprint()
    assert "s3cr3t" not in repr(a)


def test_auth_error_is_a_backend_error() -> None:
    assert issubclass(AuthError, BackendError)


def test_message_ref_hides_handle() -> None:
    ref = MessageRef("abc", 10, handle="secret-item-id")
    assert "secret-item-id" not in repr(ref)


async def test_fake_backend_round_trip() -> None:
    backend = FakeBackend()
    box = backend.add_mailbox("user@WPROD", "hunter2", "first.last@example.org")
    box.add("Subject: one\n\nbody\n")
    box.add("Subject: two\n\nbody\n")
    assert isinstance(backend, Backend)

    session = await backend.open(creds())
    assert isinstance(session, MailSession)
    assert session.email == "first.last@example.org"

    refs = await session.list_inbox()
    assert [r.size for r in refs] == [len(b"Subject: one\r\n\r\nbody\r\n")] * 2
    assert len({r.uid for r in refs}) == 2
    assert await session.fetch(refs[0]) == b"Subject: one\r\n\r\nbody\r\n"

    await session.mark_read(refs[:1])
    assert [m.is_read for m in box.inbox] == [True, False]

    await session.trash(refs[:1])
    assert len(box.inbox) == 1
    assert len(box.trashed) == 1
    with pytest.raises(BackendError):
        await session.fetch(refs[0])

    await session.send(b"Subject: hi\r\n\r\n", ["a@example.org"], save_copy=True)
    assert box.sent[0].rcpt_to == ["a@example.org"]

    await backend.close()
    assert backend.closed


async def test_fake_backend_errors() -> None:
    backend = FakeBackend()
    backend.add_mailbox("user@WPROD", "hunter2")
    with pytest.raises(AuthError):
        await backend.open(creds(password="wrong"))
    with pytest.raises(AuthError):
        await backend.open(creds(login="nobody"))

    session = await backend.open(creds())
    backend.fail("send")
    with pytest.raises(BackendError, match="send failed"):
        await session.send(b"", ["a@example.org"], save_copy=False)
