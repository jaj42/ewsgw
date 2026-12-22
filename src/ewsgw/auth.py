"""Map a client login (POP3 USER/PASS, SMTP AUTH) to Exchange credentials.

Modes (``[auth] mode``):

* ``passthrough``: the client's login and password are the Exchange ones.
* ``stored``: the login is an ``[[account]]`` name and the password its local
  password; the account's Exchange credentials are used.
* ``both``: a matching stored account wins, anything else is passed through.
"""

from __future__ import annotations

import hmac
import re
from collections.abc import Sequence

from ewsgw.backend.base import ExchangeCredentials
from ewsgw.config import AccountConfig, AuthMode, Secret

__all__ = ["CredentialResolver", "looks_like_email"]

# Deliberately loose: "local@domain.tld". "userid@WPROD" (no dot) is a login, not an address.
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s.]+$")


def looks_like_email(login: str) -> bool:
    return _EMAIL_RE.match(login) is not None


class CredentialResolver:
    def __init__(self, mode: AuthMode, accounts: Sequence[AccountConfig] = ()) -> None:
        self.mode: AuthMode = mode
        self._accounts = {a.name: a for a in accounts}

    def resolve(self, login: str, password: str) -> ExchangeCredentials | None:
        """Credentials to try against Exchange, or None if refused locally.

        Passthrough credentials are only checked by Exchange itself, when the
        back end opens the session.
        """
        if not login or not password:
            return None
        if self.mode in ("stored", "both"):
            account = self._accounts.get(login)
            if account is not None and _local_password_ok(account, password):
                return self.for_account(login)
            if self.mode == "stored":
                return None
        return ExchangeCredentials(
            login=login,
            password=Secret(password, "client"),
            email=login if looks_like_email(login) else None,
        )

    def for_account(self, name: str) -> ExchangeCredentials:
        """The Exchange credentials of a stored account (e.g. smtp.default_account)."""
        account = self._accounts[name]
        return ExchangeCredentials(
            login=account.exchange_login,
            password=account.exchange_password,
            email=account.email,
        )


def _local_password_ok(account: AccountConfig, password: str) -> bool:
    if account.local_password is None:
        return False
    return hmac.compare_digest(account.local_password.value.encode(), password.encode())
