from __future__ import annotations

import pytest

from ewsgw.auth import CredentialResolver, looks_like_email
from ewsgw.config import AccountConfig, Secret

ACCOUNTS = (
    AccountConfig(
        name="me",
        exchange_login="userid@WPROD",
        exchange_password=Secret("exchange-pw"),
        local_password=Secret("local-pw"),
        email="first.last@aphp.fr",
    ),
    AccountConfig(
        name="relay",
        exchange_login="relay@WPROD",
        exchange_password=Secret("relay-pw"),
    ),
)


@pytest.mark.parametrize(
    ("login", "expected"),
    [
        ("first.last@aphp.fr", True),
        ("a@b.co", True),
        ("userid@WPROD", False),
        ("WPROD\\userid", False),
        ("userid", False),
        ("a@b@c.fr", False),
        ("a b@c.fr", False),
    ],
)
def test_looks_like_email(login: str, expected: bool) -> None:
    assert looks_like_email(login) is expected


def test_passthrough() -> None:
    r = CredentialResolver("passthrough", ACCOUNTS)
    creds = r.resolve("userid@WPROD", "pw with spaces ")
    assert creds is not None
    assert creds.login == "userid@WPROD"
    assert creds.password.value == "pw with spaces "
    assert creds.email is None
    by_mail = r.resolve("first.last@aphp.fr", "x")
    assert by_mail is not None
    assert by_mail.email == "first.last@aphp.fr"
    # Stored accounts are ignored in passthrough mode.
    me = r.resolve("me", "local-pw")
    assert me is not None
    assert me.login == "me"


def test_empty_login_or_password_refused() -> None:
    r = CredentialResolver("passthrough")
    assert r.resolve("", "pw") is None
    assert r.resolve("user", "") is None


def test_stored() -> None:
    r = CredentialResolver("stored", ACCOUNTS)
    creds = r.resolve("me", "local-pw")
    assert creds is not None
    assert creds.login == "userid@WPROD"
    assert creds.password.value == "exchange-pw"
    assert creds.email == "first.last@aphp.fr"
    assert r.resolve("me", "wrong") is None
    assert r.resolve("userid@WPROD", "exchange-pw") is None
    # No local password: never usable for client logins.
    assert r.resolve("relay", "relay-pw") is None


def test_both_prefers_stored_then_passes_through() -> None:
    r = CredentialResolver("both", ACCOUNTS)
    stored = r.resolve("me", "local-pw")
    assert stored is not None
    assert stored.login == "userid@WPROD"
    other = r.resolve("userid@WPROD", "exchange-pw")
    assert other is not None
    assert other.login == "userid@WPROD"
    assert other.password.value == "exchange-pw"


def test_for_account() -> None:
    creds = CredentialResolver("passthrough", ACCOUNTS).for_account("relay")
    assert creds.login == "relay@WPROD"
    assert creds.password.value == "relay-pw"
    assert creds.email is None
