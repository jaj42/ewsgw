"""Exchange back ends. The registry of implementations is added with the EWS back end."""

from ewsgw.backend.base import (
    MAX_UID_LENGTH,
    AuthError,
    Backend,
    BackendError,
    ExchangeCredentials,
    MailSession,
    MessageRef,
    stable_uid,
)

__all__ = [
    "MAX_UID_LENGTH",
    "AuthError",
    "Backend",
    "BackendError",
    "ExchangeCredentials",
    "MailSession",
    "MessageRef",
    "stable_uid",
]
