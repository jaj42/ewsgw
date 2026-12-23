from __future__ import annotations

import socket
from pathlib import Path

import pytest

from ewsgw.cli import EXIT_CONFIG, EXIT_ERROR, EXIT_OK, default_config_path, main

URL = "https://mail.example.org/ews/Exchange.asmx"


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(text)
    return path


def test_check_ok(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(
        tmp_path,
        f"""
[backend]
url = "{URL}"
[[account]]
name = "me"
exchange_login = "user@WPROD"
exchange_password = "hunter2"
""",
    )
    assert main(["-c", str(path), "--check", "--no-login"]) == EXIT_OK
    out = capsys.readouterr().out
    assert URL in out
    assert "account: 'me' -> user@WPROD" in out
    assert "config OK" in out
    assert "hunter2" not in out


def test_check_config_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, "[backend]\n")
    assert main(["-c", str(path), "--check"]) == EXIT_CONFIG
    assert "backend.url: required key is missing" in capsys.readouterr().err


def test_missing_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["-c", str(tmp_path / "nope.toml")]) == EXIT_CONFIG
    assert "no such file" in capsys.readouterr().err


def test_run_cannot_bind(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
        path = write(
            tmp_path, f'[backend]\nurl = "{URL}"\n[pop3]\nport = {port}\n[smtp]\nenabled = false\n'
        )
        assert main(["-c", str(path)]) == EXIT_ERROR
    err = capsys.readouterr().err
    assert "cannot start" in err
    assert str(port) in err


def test_default_config_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("EWSGW_CONFIG", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert default_config_path() == tmp_path / "ewsgw" / "config.toml"
    monkeypatch.setenv("EWSGW_CONFIG", "/etc/ewsgw.toml")
    assert default_config_path() == Path("/etc/ewsgw.toml")
