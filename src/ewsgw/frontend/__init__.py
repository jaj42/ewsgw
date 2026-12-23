"""Client-facing listeners and their registry.

Like the back ends, implementations are imported lazily, only when enabled.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING

from ewsgw.frontend.base import Frontend

if TYPE_CHECKING:
    from ewsgw.auth import CredentialResolver
    from ewsgw.backend.base import Backend
    from ewsgw.config import Config

__all__ = ["FRONTENDS", "Frontend", "create_frontends"]

#: Config section -> "module:class". Later: "ldap", "caldav".
FRONTENDS: dict[str, str] = {
    "pop3": "ewsgw.frontend.pop3:Pop3Server",
    "smtp": "ewsgw.frontend.smtp:SmtpServer",
}


def create_frontends(cfg: Config, backend: Backend, resolver: CredentialResolver) -> list[Frontend]:
    """Instantiate (without starting) every front end enabled in ``cfg``."""
    frontends: list[Frontend] = []
    for name, target in FRONTENDS.items():
        section = getattr(cfg, name)
        if section.enabled:
            module_name, _, class_name = target.partition(":")
            cls = getattr(importlib.import_module(module_name), class_name)
            frontends.append(cls(section, backend, resolver))
    return frontends
