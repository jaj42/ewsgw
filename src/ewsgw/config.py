"""Configuration: TOML file -> frozen, validated dataclasses.

Every table and key is checked: unknown keys, wrong types and bad values raise
`ConfigError` with the dotted path of the offending key, so typos are caught at
start-up (or with ``ewsgw --check``) rather than silently ignored.

Secrets can be given inline (``password``), read from a file (``password_file``)
or from an environment variable (``password_env``). They are loaded eagerly so a
missing file or variable is reported at load time, and kept in `Secret` objects
whose ``repr`` never shows the value.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, TypeVar, cast
from urllib.parse import urlparse

__all__ = [
    "AccountConfig",
    "AuthConfig",
    "AuthMode",
    "BackendConfig",
    "Config",
    "ConfigError",
    "EwsAuthType",
    "LogConfig",
    "Pop3Config",
    "Secret",
    "SmtpConfig",
    "load_config",
    "log_level",
    "parse_config",
]

AuthMode = Literal["passthrough", "stored", "both"]
EwsAuthType = Literal["auto", "ntlm", "basic"]

BACKEND_TYPES = ("ews",)
AUTH_MODES: tuple[AuthMode, ...] = ("passthrough", "stored", "both")
EWS_AUTH_TYPES: tuple[EwsAuthType, ...] = ("auto", "ntlm", "basic")
DELETE_ACTIONS = ("trash",)
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


class ConfigError(Exception):
    """The configuration file is missing, unreadable or invalid."""


@dataclass(frozen=True, repr=False)
class Secret:
    """A secret string that does not leak through ``repr``/``str``/logging."""

    value: str = field(compare=False)
    source: str = "inline"

    def __repr__(self) -> str:
        return f"Secret(<{self.source}>)"

    __str__ = __repr__


@dataclass(frozen=True)
class LogConfig:
    level: str = "INFO"


@dataclass(frozen=True)
class BackendConfig:
    url: str
    type: str = "ews"
    auth: EwsAuthType = "auto"
    session_ttl: int = 1800
    timeout: int = 120
    verify_tls: bool = True
    ca_file: Path | None = None


@dataclass(frozen=True)
class Pop3Config:
    enabled: bool = True
    listen: str = "127.0.0.1"
    port: int = 1110
    mark_read_on_retr: bool = False
    delete_action: str = "trash"
    idle_timeout: int = 600


@dataclass(frozen=True)
class SmtpConfig:
    enabled: bool = True
    listen: str = "127.0.0.1"
    port: int = 1025
    save_in_sent: bool = True
    require_auth: bool = True
    auth_require_tls: bool = False
    allow_unauthenticated_from: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    default_account: str | None = None
    idle_timeout: int = 300


@dataclass(frozen=True)
class AuthConfig:
    mode: AuthMode = "passthrough"


@dataclass(frozen=True)
class AccountConfig:
    name: str
    exchange_login: str
    exchange_password: Secret
    local_password: Secret | None = None
    email: str | None = None


@dataclass(frozen=True)
class Config:
    backend: BackendConfig
    log: LogConfig = LogConfig()
    pop3: Pop3Config = Pop3Config()
    smtp: SmtpConfig = SmtpConfig()
    auth: AuthConfig = AuthConfig()
    accounts: tuple[AccountConfig, ...] = ()
    path: Path | None = None

    def account(self, name: str) -> AccountConfig | None:
        return next((a for a in self.accounts if a.name == name), None)


# --------------------------------------------------------------------------- #
# Low-level typed access to TOML tables.

T = TypeVar("T")


class _Table:
    """Wraps a TOML table, gives typed getters and reports unknown keys."""

    def __init__(self, data: Mapping[str, Any], path: str) -> None:
        self.data = data
        self.path = path
        self._seen: set[str] = set()

    def key(self, key: str) -> str:
        return f"{self.path}.{key}" if self.path else key

    def has(self, key: str) -> bool:
        return key in self.data

    def raw(self, key: str, kind: type[T], what: str) -> T | None:
        """Return the value if present (type-checked), else None."""
        self._seen.add(key)
        if key not in self.data:
            return None
        value = self.data[key]
        # bool is a subclass of int: never accept it where a number is wanted.
        if not isinstance(value, kind) or (isinstance(value, bool) and kind is not bool):
            raise ConfigError(
                f"{self.key(key)}: expected {what}, got {type(value).__name__} {value!r}"
            )
        return value

    def opt_str(self, key: str) -> str | None:
        value = self.raw(key, str, "a string")
        if value is not None and not value.strip():
            raise ConfigError(f"{self.key(key)}: must not be empty")
        return value

    def req_str(self, key: str) -> str:
        value = self.opt_str(key)
        if value is None:
            raise ConfigError(f"{self.key(key)}: required key is missing")
        return value

    def get_str(self, key: str, default: str) -> str:
        value = self.opt_str(key)
        return default if value is None else value

    def get_bool(self, key: str, default: bool) -> bool:
        value = self.raw(key, bool, "true or false")
        return default if value is None else value

    def get_int(self, key: str, default: int, *, lo: int = 0, hi: int | None = None) -> int:
        value = self.raw(key, int, "an integer")
        if value is None:
            return default
        if value < lo or (hi is not None and value > hi):
            bounds = f"between {lo} and {hi}" if hi is not None else f">= {lo}"
            raise ConfigError(f"{self.key(key)}: must be {bounds}, got {value}")
        return value

    def get_choice(self, key: str, choices: tuple[T, ...], default: T) -> T:
        value = self.raw(key, str, "a string")
        if value is None:
            return default
        if value not in choices:
            options = ", ".join(repr(c) for c in choices)
            raise ConfigError(f"{self.key(key)}: must be one of {options}, got {value!r}")
        return cast(T, value)

    def str_list(self, key: str) -> list[str]:
        value: list[Any] = self.raw(key, list, "a list of strings") or []
        for item in value:
            if not isinstance(item, str):
                raise ConfigError(f"{self.key(key)}: expected a list of strings, got {item!r}")
        return value

    def table(self, key: str) -> _Table:
        value: dict[str, Any] = self.raw(key, dict, "a table") or {}
        return _Table(value, self.key(key))

    def check_unknown(self) -> None:
        unknown = sorted(set(self.data) - self._seen)
        if unknown:
            names = ", ".join(self.key(k) for k in unknown)
            raise ConfigError(f"unknown key(s): {names}")


# --------------------------------------------------------------------------- #
# Secrets.


def _secret(
    t: _Table, prefix: str, env: Mapping[str, str], base_dir: Path | None, *, required: bool
) -> Secret | None:
    """Read ``<prefix>``, ``<prefix>_file`` or ``<prefix>_env`` (exactly one)."""
    keys = (prefix, f"{prefix}_file", f"{prefix}_env")
    given = [k for k in keys if t.has(k)]
    for k in keys:
        t.opt_str(k)  # type-check and mark as seen
    if len(given) > 1:
        raise ConfigError(f"{t.key(prefix)}: give only one of {', '.join(given)}")
    if not given:
        if required:
            raise ConfigError(f"{t.key(prefix)}: one of {', '.join(keys)} is required")
        return None

    key = given[0]
    raw = t.req_str(key)
    if key == prefix:
        return Secret(raw, "inline")
    if key.endswith("_env"):
        if raw not in env:
            raise ConfigError(f"{t.key(key)}: environment variable {raw} is not set")
        return Secret(env[raw], f"env:{raw}")

    path = Path(raw).expanduser()
    if not path.is_absolute() and base_dir is not None:
        path = base_dir / path
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise ConfigError(f"{t.key(key)}: cannot read {path}: {e.strerror or e}") from e
    value = text.rstrip("\r\n")
    if not value:
        raise ConfigError(f"{t.key(key)}: {path} is empty")
    return Secret(value, f"file:{path}")


# --------------------------------------------------------------------------- #
# Sections.


def _parse_log(t: _Table) -> LogConfig:
    level = t.get_str("level", "INFO").upper()
    if level not in LOG_LEVELS:
        raise ConfigError(f"log.level: must be one of {', '.join(LOG_LEVELS)}, got {level!r}")
    t.check_unknown()
    return LogConfig(level=level)


def _parse_backend(t: _Table, base_dir: Path | None) -> BackendConfig:
    type_ = t.get_choice("type", BACKEND_TYPES, "ews")
    url = t.req_str("url")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ConfigError(f"backend.url: expected an http(s) URL, got {url!r}")
    ca_file_raw = t.opt_str("ca_file")
    ca_file: Path | None = None
    if ca_file_raw is not None:
        ca_file = Path(ca_file_raw).expanduser()
        if not ca_file.is_absolute() and base_dir is not None:
            ca_file = base_dir / ca_file
        if not ca_file.is_file():
            raise ConfigError(f"backend.ca_file: {ca_file} does not exist")
    cfg = BackendConfig(
        type=type_,
        url=url,
        auth=t.get_choice("auth", EWS_AUTH_TYPES, "auto"),
        session_ttl=t.get_int("session_ttl", 1800),
        timeout=t.get_int("timeout", 120, lo=1),
        verify_tls=t.get_bool("verify_tls", True),
        ca_file=ca_file,
    )
    t.check_unknown()
    return cfg


def _parse_listen(t: _Table, default: str) -> str:
    listen = t.get_str("listen", default)
    try:
        ipaddress.ip_address(listen)
    except ValueError:
        # A host name is fine too (e.g. "localhost"); just reject obvious junk.
        if any(c.isspace() for c in listen) or "/" in listen:
            raise ConfigError(f"{t.key('listen')}: invalid address {listen!r}") from None
    return listen


def _parse_pop3(t: _Table) -> Pop3Config:
    d = Pop3Config()
    cfg = Pop3Config(
        enabled=t.get_bool("enabled", d.enabled),
        listen=_parse_listen(t, d.listen),
        port=t.get_int("port", d.port, lo=1, hi=65535),
        mark_read_on_retr=t.get_bool("mark_read_on_retr", d.mark_read_on_retr),
        delete_action=t.get_choice("delete_action", DELETE_ACTIONS, d.delete_action),
        idle_timeout=t.get_int("idle_timeout", d.idle_timeout, lo=1),
    )
    t.check_unknown()
    return cfg


def _parse_smtp(t: _Table) -> SmtpConfig:
    d = SmtpConfig()
    networks = []
    for item in t.str_list("allow_unauthenticated_from"):
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise ConfigError(
                f"smtp.allow_unauthenticated_from: invalid address or network {item!r}"
            ) from None
    cfg = SmtpConfig(
        enabled=t.get_bool("enabled", d.enabled),
        listen=_parse_listen(t, d.listen),
        port=t.get_int("port", d.port, lo=1, hi=65535),
        save_in_sent=t.get_bool("save_in_sent", d.save_in_sent),
        require_auth=t.get_bool("require_auth", d.require_auth),
        auth_require_tls=t.get_bool("auth_require_tls", d.auth_require_tls),
        allow_unauthenticated_from=tuple(networks),
        default_account=t.opt_str("default_account"),
        idle_timeout=t.get_int("idle_timeout", d.idle_timeout, lo=1),
    )
    t.check_unknown()
    return cfg


def _parse_auth(t: _Table) -> AuthConfig:
    cfg = AuthConfig(mode=t.get_choice("mode", AUTH_MODES, "passthrough"))
    t.check_unknown()
    return cfg


def _parse_account(t: _Table, env: Mapping[str, str], base_dir: Path | None) -> AccountConfig:
    name = t.req_str("name")
    exchange_login = t.req_str("exchange_login")
    exchange_password = _secret(t, "exchange_password", env, base_dir, required=True)
    assert exchange_password is not None
    # The local password is what POP3/SMTP clients send. Without one the account
    # can only be used as smtp.default_account for unauthenticated relaying.
    local_password = _secret(t, "local_password", env, base_dir, required=False)
    email = t.opt_str("email")
    if email is not None and "@" not in email:
        raise ConfigError(f"{t.key('email')}: not an email address: {email!r}")
    t.check_unknown()
    return AccountConfig(
        name=name,
        exchange_login=exchange_login,
        exchange_password=exchange_password,
        local_password=local_password,
        email=email,
    )


def parse_config(
    data: Mapping[str, Any],
    *,
    env: Mapping[str, str] | None = None,
    base_dir: Path | None = None,
    path: Path | None = None,
) -> Config:
    """Validate an already-parsed TOML document and build a `Config`.

    ``env`` defaults to ``os.environ``; ``base_dir`` resolves relative file paths
    (normally the directory holding the config file).
    """
    env = os.environ if env is None else env
    root = _Table(data, "")

    log = _parse_log(root.table("log"))
    backend = _parse_backend(root.table("backend"), base_dir)
    pop3 = _parse_pop3(root.table("pop3"))
    smtp = _parse_smtp(root.table("smtp"))
    auth = _parse_auth(root.table("auth"))

    raw_accounts: list[Any] = root.raw("account", list, "an array of tables ([[account]])") or []
    accounts: list[AccountConfig] = []
    for i, item in enumerate(raw_accounts):
        if not isinstance(item, dict):
            raise ConfigError(f"account[{i}]: expected a table ([[account]])")
        accounts.append(_parse_account(_Table(item, f"account[{i}]"), env, base_dir))
    root.check_unknown()

    cfg = Config(
        log=log,
        backend=backend,
        pop3=pop3,
        smtp=smtp,
        auth=auth,
        accounts=tuple(accounts),
        path=path,
    )
    _validate(cfg)
    return cfg


def _validate(cfg: Config) -> None:
    """Cross-section checks."""
    if not (cfg.pop3.enabled or cfg.smtp.enabled):
        raise ConfigError("nothing to do: both pop3 and smtp are disabled")

    names = [a.name for a in cfg.accounts]
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        raise ConfigError(f"account: duplicate name(s): {', '.join(dupes)}")

    if cfg.auth.mode in ("stored", "both"):
        usable = [a for a in cfg.accounts if a.local_password is not None]
        if not usable:
            raise ConfigError(
                f"auth.mode = {cfg.auth.mode!r} needs at least one [[account]] "
                "with a local_password (or local_password_file / local_password_env)"
            )

    s = cfg.smtp
    if s.default_account is not None and cfg.account(s.default_account) is None:
        raise ConfigError(f"smtp.default_account: no [[account]] named {s.default_account!r}")
    if s.enabled and s.allow_unauthenticated_from and s.default_account is None:
        raise ConfigError(
            "smtp.allow_unauthenticated_from needs smtp.default_account "
            "(the account used to send unauthenticated mail)"
        )
    if s.enabled and not s.require_auth and s.default_account is None:
        raise ConfigError("smtp.require_auth = false needs smtp.default_account")


def load_config(path: str | os.PathLike[str], *, env: Mapping[str, str] | None = None) -> Config:
    """Read and validate a TOML configuration file."""
    p = Path(path).expanduser()
    try:
        with p.open("rb") as f:
            data = tomllib.load(f)
    except FileNotFoundError:
        raise ConfigError(f"{p}: no such file") from None
    except OSError as e:
        raise ConfigError(f"{p}: {e.strerror or e}") from e
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{p}: invalid TOML: {e}") from e
    return parse_config(data, env=env, base_dir=p.parent.resolve(), path=p)


def log_level(name: str) -> int:
    return logging.getLevelNamesMapping()[name.upper()]
