"""Command-line entry point: ``ewsgw [-c CONFIG]`` serves, ``--check`` tests the setup."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .auth import CredentialResolver
from .backend import AuthError, BackendError, ExchangeCredentials, create_backend
from .config import Config, ConfigError, load_config, log_level
from .server import run

log = logging.getLogger("ewsgw")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_CONFIG = 2


def default_config_path() -> Path:
    if env := os.environ.get("EWSGW_CONFIG"):
        return Path(env)
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "ewsgw" / "config.toml"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ewsgw",
        description="POP3 + SMTP gateway to Microsoft Exchange (EWS).",
    )
    p.add_argument(
        "-c",
        "--config",
        type=Path,
        default=None,
        help="TOML config file (default: $EWSGW_CONFIG or $XDG_CONFIG_HOME/ewsgw/config.toml)",
    )
    p.add_argument(
        "--check",
        action="store_true",
        help="validate the configuration, test the Exchange login of every [[account]], and exit",
    )
    p.add_argument(
        "--user",
        metavar="LOGIN",
        help="with --check: also test this Exchange login (passthrough); asks for the password",
    )
    p.add_argument(
        "--no-login",
        action="store_true",
        help="with --check: only validate the configuration, do not contact Exchange",
    )
    p.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        type=str.upper,
        help="override [log] level",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def setup_logging(level: str) -> None:
    logging.basicConfig(
        level=log_level(level),
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        stream=sys.stderr,
        force=True,
    )
    # At DEBUG, exchangelib logs the auth type and server version it detects. These
    # loggers stay at INFO because they would leak secrets: exchangelib.util dumps
    # request headers (Basic auth password) and message XML, spnego dumps NTLM tokens.
    # urllib3 and requests_ntlm are only noisy.
    if level == "DEBUG":
        for name in ("exchangelib.util", "spnego", "urllib3", "requests_ntlm"):
            logging.getLogger(name).setLevel(logging.INFO)
    # aiosmtpd logs every connection, command and peer at INFO; ewsgw.smtp logs what matters.
    if level != "DEBUG":
        logging.getLogger("mail.log").setLevel(logging.WARNING)


def describe(cfg: Config) -> list[str]:
    """Human-readable summary of the effective configuration (no secrets)."""
    b, p, s = cfg.backend, cfg.pop3, cfg.smtp
    lines = [
        f"config:  {cfg.path}",
        f"backend: {b.type} {b.url} (auth={b.auth}, session_ttl={b.session_ttl}s, "
        f"timeout={b.timeout}s, verify_tls={b.verify_tls})",
        f"auth:    mode={cfg.auth.mode}",
    ]
    if p.enabled:
        lines.append(
            f"pop3:    {p.listen}:{p.port} (mark_read_on_retr={p.mark_read_on_retr}, "
            f"delete_action={p.delete_action}, idle_timeout={p.idle_timeout}s)"
        )
    else:
        lines.append("pop3:    disabled")
    if s.enabled:
        extra = ""
        if s.allow_unauthenticated_from:
            nets = ", ".join(str(n) for n in s.allow_unauthenticated_from)
            extra = f", unauthenticated from {nets} as {s.default_account!r}"
        lines.append(
            f"smtp:    {s.listen}:{s.port} (save_in_sent={s.save_in_sent}, "
            f"require_auth={s.require_auth}{extra})"
        )
    else:
        lines.append("smtp:    disabled")
    for a in cfg.accounts:
        local = a.local_password.source if a.local_password else "none (relay only)"
        lines.append(
            f"account: {a.name!r} -> {a.exchange_login} "
            f"(exchange password: {a.exchange_password.source}, local password: {local}"
            + (f", email: {a.email}" if a.email else "")
            + ")"
        )
    return lines


async def check_logins(cfg: Config, targets: Sequence[tuple[str, ExchangeCredentials]]) -> bool:
    """Log in with each set of credentials and count the inbox. True if all worked."""
    backend = create_backend(cfg.backend)
    ok = True
    try:
        for label, creds in targets:
            try:
                session = await backend.open(creds)
                refs = await session.list_inbox()
            except AuthError as e:
                print(f"login:   {label}: refused: {e}")
                ok = False
            except BackendError as e:
                print(f"login:   {label}: failed: {e}")
                ok = False
            else:
                print(f"login:   {label} -> {session.email} ({len(refs)} message(s) in inbox)")
    finally:
        await backend.close()
    return ok


def login_targets(cfg: Config, user: str | None) -> list[tuple[str, ExchangeCredentials]]:
    resolver = CredentialResolver(cfg.auth.mode, cfg.accounts)
    targets = [
        (f"{a.name!r} ({a.exchange_login})", resolver.for_account(a.name)) for a in cfg.accounts
    ]
    if user is not None:
        password = getpass.getpass(f"Exchange password for {user}: ")
        creds = CredentialResolver("passthrough").resolve(user, password)
        if creds is None:
            raise ValueError("an empty login or password cannot be tested")
        targets.append((user, creds))
    return targets


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config_path: Path = args.config or default_config_path()

    try:
        cfg = load_config(config_path)
    except ConfigError as e:
        print(f"ewsgw: config error: {e}", file=sys.stderr)
        return EXIT_CONFIG

    setup_logging(args.log_level or cfg.log.level)

    if args.check:
        for line in describe(cfg):
            print(line)
        print("config OK")
        if args.no_login:
            return EXIT_OK
        try:
            targets = login_targets(cfg, args.user)
        except ValueError as e:
            print(f"ewsgw: {e}", file=sys.stderr)
            return EXIT_ERROR
        if not targets:
            print("login:   no [[account]] to test; use --user LOGIN to test a passthrough login")
            return EXIT_OK
        return EXIT_OK if asyncio.run(check_logins(cfg, targets)) else EXIT_ERROR

    try:
        asyncio.run(run(cfg))
    except OSError as e:
        log.error("cannot start: %s", e)
        return EXIT_ERROR
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
