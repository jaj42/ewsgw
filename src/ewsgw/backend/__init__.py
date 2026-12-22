"""Exchange back ends and their registry.

Implementations are imported lazily: front ends and tests import only the
Protocols from `ewsgw.backend.base`, without pulling in exchangelib.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING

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

if TYPE_CHECKING:
    from ewsgw.config import BackendConfig

__all__ = [
    "BACKENDS",
    "MAX_UID_LENGTH",
    "AuthError",
    "Backend",
    "BackendError",
    "ExchangeCredentials",
    "MailSession",
    "MessageRef",
    "create_backend",
    "stable_uid",
]

#: ``backend.type`` -> "module:class". Later: "graph", "activesync".
BACKENDS: dict[str, str] = {
    "ews": "ewsgw.backend.ews:EwsBackend",
}


def create_backend(cfg: BackendConfig) -> Backend:
    """Instantiate the back end named by ``cfg.type``."""
    module_name, _, class_name = BACKENDS[cfg.type].partition(":")
    cls = getattr(importlib.import_module(module_name), class_name)
    return cls(cfg)
