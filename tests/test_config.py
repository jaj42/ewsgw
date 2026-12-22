from __future__ import annotations

import ipaddress
import tomllib
from pathlib import Path
from typing import Any

import pytest

from ewsgw.config import ConfigError, Secret, load_config, parse_config

ROOT = Path(__file__).resolve().parent.parent
URL = "https://mail.example.org/ews/Exchange.asmx"


def minimal(**sections: Any) -> dict[str, Any]:
    data: dict[str, Any] = {"backend": {"url": URL}}
    data.update(sections)
    return data


def parse(data: dict[str, Any], env: dict[str, str] | None = None, base_dir: Path | None = None):
    return parse_config(data, env=env or {}, base_dir=base_dir)


def account(**kw: Any) -> dict[str, Any]:
    acc = {"name": "me", "exchange_login": "user@WPROD", "exchange_password": "x"}
    acc.update(kw)
    return acc


def test_defaults() -> None:
    cfg = parse(minimal())
    assert cfg.backend.url == URL
    assert cfg.backend.type == "ews"
    assert cfg.backend.auth == "auto"
    assert cfg.backend.session_ttl == 1800
    assert cfg.pop3.port == 1110
    assert cfg.pop3.mark_read_on_retr is False
    assert cfg.smtp.port == 1025
    assert cfg.smtp.save_in_sent is True
    assert cfg.auth.mode == "passthrough"
    assert cfg.accounts == ()


def test_example_config_parses() -> None:
    with (ROOT / "config.example.toml").open("rb") as f:
        data = tomllib.load(f)
    cfg = parse(data)
    assert cfg.backend.url.startswith("https://")


def test_load_config_from_file(tmp_path: Path) -> None:
    (tmp_path / "pw").write_text("s3cret\n")
    (tmp_path / "c.toml").write_text(
        f"""
[backend]
url = "{URL}"
[auth]
mode = "stored"
[[account]]
name = "me"
local_password = "local"
exchange_login = "user@WPROD"
exchange_password_file = "pw"
email = "first.last@example.org"
"""
    )
    cfg = load_config(tmp_path / "c.toml", env={})
    acc = cfg.account("me")
    assert acc is not None
    assert acc.exchange_password.value == "s3cret"  # relative to config dir, newline stripped
    assert acc.email == "first.last@example.org"
    assert cfg.account("other") is None


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="no such file"):
        load_config(tmp_path / "nope.toml")


def test_invalid_toml(tmp_path: Path) -> None:
    (tmp_path / "c.toml").write_text("[backend\n")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(tmp_path / "c.toml")


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({}, r"backend\.url: required key is missing"),
        ({"backend": {"url": "ftp://x"}}, r"backend\.url: expected an http\(s\) URL"),
        ({"backend": {"url": URL, "type": "graph"}}, r"backend\.type: must be one of 'ews'"),
        ({"backend": {"url": URL, "auth": "kerberos"}}, r"backend\.auth: must be one of"),
        ({"backend": {"url": URL, "timeout": 0}}, r"backend\.timeout: must be >= 1"),
        ({"backend": {"url": URL, "timeout": "10"}}, r"backend\.timeout: expected an integer"),
        (
            {"backend": {"url": URL, "verify_tls": 1}},
            r"backend\.verify_tls: expected true or false",
        ),
        ({"backend": {"url": URL, "urll": "x"}}, r"unknown key\(s\): backend\.urll"),
        (minimal(bogus={}), r"unknown key\(s\): bogus"),
        (minimal(log={"level": "LOUD"}), r"log\.level: must be one of"),
        (minimal(pop3={"port": 70000}), r"pop3\.port: must be between 1 and 65535"),
        (minimal(pop3={"port": True}), r"pop3\.port: expected an integer, got bool"),
        (minimal(pop3={"listen": "not an address"}), r"pop3\.listen: invalid address"),
        (minimal(pop3={"delete_action": "delete"}), r"pop3\.delete_action: must be one of"),
        (minimal(smtp={"allow_unauthenticated_from": ["x"]}), r"invalid address or network 'x'"),
        (minimal(smtp={"allow_unauthenticated_from": "127.0.0.1"}), r"expected a list"),
        (minimal(auth={"mode": "magic"}), r"auth\.mode: must be one of"),
        (
            minimal(pop3={"enabled": False}, smtp={"enabled": False}),
            r"both pop3 and smtp are disabled",
        ),
        (minimal(auth={"mode": "stored"}), r"needs at least one \[\[account\]\]"),
        (
            minimal(auth={"mode": "stored"}, account=[account()]),
            r"needs at least one \[\[account\]\] with a local_password",
        ),
        (minimal(account=[account(), account()]), r"duplicate name\(s\): me"),
        (minimal(account={"name": "me"}), r"account: expected an array of tables"),
        (minimal(account=[account(name="")]), r"account\[0\]\.name: must not be empty"),
        (minimal(account=[account(email="nope")]), r"account\[0\]\.email: not an email"),
        (minimal(account=[account(extra=1)]), r"unknown key\(s\): account\[0\]\.extra"),
        (
            minimal(account=[{"name": "me", "exchange_login": "u"}]),
            r"account\[0\]\.exchange_password: one of exchange_password, "
            r"exchange_password_file, exchange_password_env is required",
        ),
        (
            minimal(account=[account(exchange_password_env="PW")]),
            r"give only one of exchange_password, exchange_password_env",
        ),
        (
            minimal(account=[account(exchange_password=None, exchange_password_env="PW")]),
            r"expected a string",
        ),
        (minimal(smtp={"default_account": "ghost"}), r"no \[\[account\]\] named 'ghost'"),
        (
            minimal(smtp={"allow_unauthenticated_from": ["127.0.0.1"]}),
            r"allow_unauthenticated_from needs smtp\.default_account",
        ),
        (minimal(smtp={"require_auth": False}), r"require_auth = false needs smtp.default_account"),
    ],
)
def test_errors(data: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse(data)


def test_secret_env() -> None:
    acc = account(exchange_password_env="EWS_PW")
    del acc["exchange_password"]
    cfg = parse(minimal(account=[acc]), env={"EWS_PW": "from-env"})
    assert cfg.accounts[0].exchange_password.value == "from-env"
    assert cfg.accounts[0].exchange_password.source == "env:EWS_PW"


def test_secret_env_missing() -> None:
    acc = account(exchange_password_env="EWS_PW")
    del acc["exchange_password"]
    with pytest.raises(ConfigError, match="environment variable EWS_PW is not set"):
        parse(minimal(account=[acc]))


def test_secret_file_missing(tmp_path: Path) -> None:
    acc = account(exchange_password_file="missing")
    del acc["exchange_password"]
    with pytest.raises(ConfigError, match=r"exchange_password_file: cannot read .*missing"):
        parse(minimal(account=[acc]), base_dir=tmp_path)


def test_secret_file_empty(tmp_path: Path) -> None:
    (tmp_path / "pw").write_text("\n")
    acc = account(exchange_password_file=str(tmp_path / "pw"))
    del acc["exchange_password"]
    with pytest.raises(ConfigError, match="is empty"):
        parse(minimal(account=[acc]))


def test_secret_file_keeps_inner_whitespace(tmp_path: Path) -> None:
    (tmp_path / "pw").write_text(" pass word \r\n")
    acc = account(exchange_password_file=str(tmp_path / "pw"))
    del acc["exchange_password"]
    cfg = parse(minimal(account=[acc]))
    assert cfg.accounts[0].exchange_password.value == " pass word "


def test_secret_not_in_repr() -> None:
    s = Secret("hunter2", "inline")
    assert "hunter2" not in repr(s)
    assert "hunter2" not in str(s)
    cfg = parse(minimal(account=[account(exchange_password="hunter2")]))
    assert "hunter2" not in repr(cfg)


def test_smtp_relay_config() -> None:
    cfg = parse(
        minimal(
            smtp={
                "allow_unauthenticated_from": ["127.0.0.1", "::1", "10.0.0.0/8"],
                "default_account": "me",
            },
            account=[account()],
        )
    )
    assert cfg.smtp.allow_unauthenticated_from == (
        ipaddress.ip_network("127.0.0.1/32"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("10.0.0.0/8"),
    )
    # An account without a local password is fine in passthrough mode (relay only).
    assert cfg.accounts[0].local_password is None


def test_log_level_case_insensitive() -> None:
    assert parse(minimal(log={"level": "debug"})).log.level == "DEBUG"


def test_ca_file(tmp_path: Path) -> None:
    (tmp_path / "ca.pem").write_text("x")
    cfg = parse({"backend": {"url": URL, "ca_file": "ca.pem"}}, base_dir=tmp_path)
    assert cfg.backend.ca_file == tmp_path / "ca.pem"
    with pytest.raises(ConfigError, match=r"backend\.ca_file: .* does not exist"):
        parse({"backend": {"url": URL, "ca_file": "nope.pem"}}, base_dir=tmp_path)
