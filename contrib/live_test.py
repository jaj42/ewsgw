#!/usr/bin/env python3
"""Live test of a running ewsgw. Read-only unless --send-self is given.

Run it next to the gateway, where Exchange can be reached:

    ewsgw -c config.toml &
    python3 contrib/live_test.py -c config.toml < logins.txt

Standard input has one login per line, ``LOGIN<TAB>PASSWORD`` (a single space also
works when the line has no tab). Blank lines and ``#`` comments are skipped. On a
terminal it prompts instead. Passwords are never printed.

It never sends DELE, and without --send-self it never sends DATA. Exit codes:
0 = all checks passed, 1 = a check failed, 2 = bad usage, input or config.

Only needs the standard library (Python 3.11 or later), not the ewsgw package.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import os
import re
import secrets
import smtplib
import socket
import sys
import time
import tomllib
from collections.abc import Generator, Iterable, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2

MAX_UID_LENGTH = 70  # RFC 1939
PLACEHOLDER_ADDRESS = "ewsgw-test@example.invalid"  # only ever used without DATA

Address = tuple[str, int]


class UsageError(Exception):
    """Bad options, input or config file."""


class CheckError(Exception):
    """A check failed."""


class Refused(CheckError):
    """The gateway refused the credentials."""


# --------------------------------------------------------------------------- #
# Input.


@dataclass(frozen=True)
class Login:
    name: str
    password: str = field(repr=False)


@dataclass(frozen=True)
class Settings:
    pop3: Address | None
    smtp: Address | None
    mark_read_on_retr: bool
    save_in_sent: bool
    addresses: dict[str, str]  # stored account name -> its email address


def parse_logins(lines: Iterable[str]) -> list[Login]:
    logins = []
    for number, raw in enumerate(lines, 1):
        line = raw.rstrip("\r\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        name, _, password = line.partition("\t" if "\t" in line else " ")
        if not name or not password:
            # Do not show the line: it may hold a password.
            raise UsageError(f"line {number}: expected LOGIN<TAB>PASSWORD")
        logins.append(Login(name, password))
    return logins


def prompt_logins() -> list[Login]:
    logins = []
    while name := input("Login (empty to start the test): ").strip():
        if password := getpass.getpass(f"Password for {name}: "):
            logins.append(Login(name, password))
        else:
            print("empty password, skipped")
    return logins


def parse_address(text: str) -> Address:
    host, sep, port = text.rpartition(":")
    host = host.removeprefix("[").removesuffix("]")
    if not sep or not host or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise argparse.ArgumentTypeError(f"expected HOST:PORT, got {text!r}")
    return host, int(port)


def looks_like_email(text: str) -> bool:
    return re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s.]+", text) is not None


def default_config_path() -> Path:
    """The same default as ewsgw."""
    if env := os.environ.get("EWSGW_CONFIG"):
        return Path(env)
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "ewsgw" / "config.toml"


def load_settings(path: Path, pop3: Address | None, smtp: Address | None) -> Settings:
    """Read what the test needs. ``ewsgw --check`` is what validates the file."""
    try:
        with path.expanduser().open("rb") as f:
            data = tomllib.load(f)
    except OSError as e:
        raise UsageError(f"{path}: {e.strerror or e}") from e
    except ValueError as e:  # invalid TOML or UTF-8
        raise UsageError(f"{path}: invalid TOML: {e}") from e

    def listener(section: str, port: int) -> Address | None:
        table: dict[str, Any] = data.get(section, {})
        if not table.get("enabled", True):
            return None
        host = table.get("listen", "127.0.0.1")
        # "All interfaces" is not an address to connect to.
        host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
        return host, table.get("port", port)

    try:
        addresses = {}
        for account in data.get("account", []):
            address = account.get("email") or account.get("exchange_login", "")
            if looks_like_email(address):
                addresses[account["name"]] = address
        return Settings(
            pop3=pop3 or listener("pop3", 1110),
            smtp=smtp or listener("smtp", 1025),
            mark_read_on_retr=data.get("pop3", {}).get("mark_read_on_retr", False),
            save_in_sent=data.get("smtp", {}).get("save_in_sent", True),
            addresses=addresses,
        )
    except (AttributeError, KeyError, TypeError) as e:
        raise UsageError(f"{path}: invalid config, run: ewsgw --check --no-login") from e


# --------------------------------------------------------------------------- #
# Output.


@dataclass
class Check:
    detail: str = ""
    ok: bool = False


class Report:
    def __init__(self, passwords: Iterable[str]) -> None:
        self.passwords = sorted(passwords, key=len, reverse=True)
        self.passed = self.failed = self.skipped = 0

    def line(self, status: str, name: str, timing: str, detail: str) -> None:
        # Nothing should contain a password; this is a safety net for server replies.
        for password in self.passwords:
            detail = detail.replace(password, "****")
        print(f"{status}  {name:<26} {timing:>8}  {detail}".rstrip(), flush=True)

    @contextmanager
    def check(self, name: str) -> Generator[Check]:
        """Report the block as one check. Failures are swallowed, except `Refused`."""
        check = Check()
        start = time.perf_counter()
        try:
            yield check
        except (CheckError, OSError, ValueError) as e:  # SMTPException is an OSError
            self.failed += 1
            detail = str(e) or type(e).__name__
            self.line("FAIL", name, f"{time.perf_counter() - start:.2f}s", detail)
            if isinstance(e, Refused):
                raise
        else:
            check.ok = True
            self.passed += 1
            self.line("PASS", name, f"{time.perf_counter() - start:.2f}s", check.detail)

    def skip(self, name: str, reason: str) -> None:
        self.skipped += 1
        self.line("SKIP", name, "-", reason)


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise CheckError(message)


# --------------------------------------------------------------------------- #
# POP3.


class Pop3Client:
    """Minimal client. poplib rejects lines over 2048 octets, which real mail can have."""

    def __init__(self, address: Address, timeout: float) -> None:
        self._sock = socket.create_connection(address, timeout)
        self._file = self._sock.makefile("rb")

    def __enter__(self) -> Pop3Client:
        return self

    def __exit__(self, *_: object) -> None:
        self._file.close()
        self._sock.close()

    def _line(self) -> bytes:
        line = self._file.readline()
        expect(line.endswith(b"\n"), "connection closed by the server")
        return line

    def reply(self) -> str:
        line = self._line().decode("utf-8", "replace").rstrip("\r\n")
        if not line.startswith("+OK"):
            raise (Refused if line.startswith("-ERR [AUTH]") else CheckError)(line)
        return line.removeprefix("+OK").strip()

    def cmd(self, line: str) -> str:
        self._sock.sendall(line.encode() + b"\r\n")
        return self.reply()

    def multi(self, line: str) -> bytes:
        """The body of a multi-line reply, without dot-stuffing or terminator."""
        self.cmd(line)
        body = []
        while (row := self._line()) != b".\r\n":
            body.append(row[1:] if row.startswith(b".") else row)
        return b"".join(body)

    def listing(self, command: str) -> dict[int, str]:
        rows = {}
        for row in self.multi(command).decode("ascii", "replace").splitlines():
            number, _, value = row.partition(" ")
            expect(number.isdecimal() and bool(value), f"malformed {command} line: {row!r}")
            rows[int(number)] = value
        return rows

    def login(self, name: str, password: str) -> str:
        self.cmd(f"USER {name}")
        return self.cmd(f"PASS {password}")


def header_block(message: bytes) -> bytes:
    head, sep, _ = message.partition(b"\r\n\r\n")
    expect(bool(sep), "no blank line after the headers")
    expect(re.match(rb"[!-9;-~]+:", head) is not None, "does not start with a header field")
    return head


def test_pop3(
    report: Report, address: Address, login: Login, settings: Settings, args: argparse.Namespace
) -> None:
    client: Pop3Client | None = None
    with report.check("pop3 connect") as check:
        client = Pop3Client(address, args.timeout)
        check.detail = "{}:{}".format(*address)
    if client is None:
        return
    with client:
        with report.check("pop3 greeting") as check:
            check.detail = client.reply()
        if not check.ok:
            return
        with report.check("pop3 CAPA") as check:
            capabilities = client.multi("CAPA").decode("ascii", "replace").splitlines()
            missing = {"USER", "TOP", "UIDL"} - set(capabilities)
            expect(not missing, f"not advertised: {', '.join(sorted(missing))}")
        with report.check("pop3 USER/PASS") as check:
            check.detail = client.login(login.name, login.password)
        if not check.ok:
            return
        test_mailbox(report, client, settings, args.retr)
        with report.check("pop3 RSET, QUIT"):
            client.cmd("RSET")
            client.cmd("QUIT")


def test_mailbox(report: Report, client: Pop3Client, settings: Settings, retr: bool) -> None:
    count = total = 0
    with report.check("pop3 STAT") as stat:
        fields = client.cmd("STAT").split()
        expect(len(fields) >= 2 and all(f.isdecimal() for f in fields[:2]), "malformed reply")
        count, total = int(fields[0]), int(fields[1])
        stat.detail = f"{count} messages, {total} octets"
    if not stat.ok:
        return

    numbers = set(range(1, count + 1))
    sizes: dict[int, str] = {}
    with report.check("pop3 LIST"):
        sizes = client.listing("LIST")
        expect(sizes.keys() == numbers, f"STAT gives {count} messages, LIST {len(sizes)}")
        expect(all(s.isdecimal() for s in sizes.values()), "a size is not a number")
        expect(sum(map(int, sizes.values())) == total, "sizes do not add up to the STAT total")
    with report.check("pop3 UIDL") as check:
        uids = client.listing("UIDL")
        expect(uids.keys() == numbers, f"STAT gives {count} messages, UIDL {len(uids)}")
        longest = max(map(len, uids.values()), default=0)
        expect(longest <= MAX_UID_LENGTH, f"a UID has {longest} characters")
        expect(len(set(uids.values())) == count, "UIDs are not unique")
        check.detail = f"unique, at most {longest} characters"

    if not count:
        report.skip("pop3 TOP", "the inbox is empty")
        if retr:
            report.skip("pop3 RETR", "the inbox is empty")
        return

    # The gateway lists the inbox oldest first.
    headers: bytes | None = None
    with report.check(f"pop3 TOP {count} 0") as check:
        headers = header_block(client.multi(f"TOP {count} 0"))
        check.detail = f"{len(headers)} octets of headers"
    if not retr:
        return
    if settings.mark_read_on_retr:
        report.skip(f"pop3 RETR {count}", "WARNING: mark_read_on_retr is on, RETR is not read-only")
        return
    with report.check(f"pop3 RETR {count}") as check:
        message = client.multi(f"RETR {count}")
        retr_headers = header_block(message)
        expect(headers is None or retr_headers == headers, "headers differ from TOP")
        check.detail = f"{len(message)} octets, LIST says {sizes.get(count, '?')} (approximate)"


# --------------------------------------------------------------------------- #
# SMTP.


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def smtp_expect(reply: tuple[int, bytes], code: int) -> str:
    text = f"{reply[0]} {reply[1].decode('utf-8', 'replace')}"
    if reply[0] != code:
        raise (Refused if reply[0] == 535 else CheckError)(text)
    return text


def smtp_auth(client: smtplib.SMTP, mechanism: str, name: str, password: str) -> str:
    """Not `smtplib.SMTP.login`: it cannot send non-ASCII passwords."""
    if mechanism == "PLAIN":
        reply = client.docmd("AUTH", "PLAIN " + _b64(f"\0{name}\0{password}"))
    else:
        smtp_expect(client.docmd("AUTH", "LOGIN"), 334)
        smtp_expect(client.docmd(_b64(name)), 334)
        reply = client.docmd(_b64(password))
    return smtp_expect(reply, 235)


def smtp_connect(address: Address, timeout: float) -> smtplib.SMTP:
    # local_hostname: the default, socket.getfqdn(), may block on DNS.
    return smtplib.SMTP(*address, local_hostname="localhost", timeout=timeout)


def test_smtp(
    report: Report,
    address: Address,
    login: Login,
    settings: Settings,
    args: argparse.Namespace,
    already_sent: set[str],
) -> None:
    own = args.address or settings.addresses.get(login.name)
    if own is None and looks_like_email(login.name):
        own = login.name

    # The first AUTH opens the Exchange session, the second one should reuse it.
    for mechanism in ("PLAIN", "LOGIN"):
        client: smtplib.SMTP | None = None
        with report.check(f"smtp connect, EHLO ({mechanism})") as check:
            client = smtp_connect(address, args.timeout)
            smtp_expect(client.ehlo(), 250)
            offered = client.esmtp_features.get("auth", "").split()
            expect(mechanism in offered, f"AUTH {mechanism} is not advertised")
            check.detail = "{}:{}".format(*address)
        if client is None:
            return
        try:
            if not check.ok:
                continue
            with report.check(f"smtp AUTH {mechanism}") as check:
                check.detail = smtp_auth(client, mechanism, login.name, login.password)
            if not check.ok:
                continue
            if mechanism == "PLAIN":
                target = own or PLACEHOLDER_ADDRESS
                with report.check("smtp MAIL, RCPT, RSET") as check:
                    smtp_expect(client.mail(target), 250)
                    smtp_expect(client.rcpt(target), 250)
                    smtp_expect(client.rset(), 250)
                    check.detail = f"{target}, nothing sent"
            elif args.send_self:
                send_self(report, client, own, settings, already_sent)
            with report.check("smtp QUIT"):
                smtp_expect(client.quit(), 221)
        finally:
            client.close()


def send_self(
    report: Report,
    client: smtplib.SMTP,
    own: str | None,
    settings: Settings,
    already_sent: set[str],
) -> None:
    if own is not None and own.lower() in already_sent:
        report.skip("smtp send to self", f"already sent to {own}")
        return
    with report.check("smtp send to self") as check:
        if own is None:
            raise CheckError("your address is unknown, give it with --address")
        subject = f"ewsgw live test {secrets.token_hex(4)}"
        message = EmailMessage()
        message["From"] = message["To"] = own
        message["Subject"] = subject
        message["Date"] = formatdate(localtime=True)
        message["Message-ID"] = make_msgid(domain=own.rpartition("@")[2])
        message.set_content("Test message from ewsgw contrib/live_test.py.\n")
        already_sent.add(own.lower())  # even if it fails: it may have been sent
        smtp_expect(client.mail(own), 250)
        smtp_expect(client.rcpt(own), 250)
        smtp_expect(client.data(message.as_bytes(policy=SMTP_POLICY)), 250)
        where = "the inbox and Sent Items" if settings.save_in_sent else "the inbox"
        check.detail = f"now look for {subject!r} in {where}"


# --------------------------------------------------------------------------- #


def test_wrong_password(
    report: Report, settings: Settings, login: Login, args: argparse.Namespace
) -> None:
    wrong = f"wrong-{secrets.token_hex(8)}"
    if settings.smtp:
        with report.check("smtp wrong password") as check:
            client = smtp_connect(settings.smtp, args.timeout)
            try:
                smtp_expect(client.ehlo(), 250)
                smtp_auth(client, "PLAIN", login.name, wrong)
            except Refused as e:
                check.detail = str(e)
            else:
                raise CheckError("accepted")
            finally:
                client.close()
    if settings.pop3:
        with (
            report.check("pop3 wrong password") as check,
            Pop3Client(settings.pop3, args.timeout) as client,
        ):
            client.reply()
            try:
                client.login(login.name, wrong)
            except Refused as e:
                check.detail = str(e)
            else:
                raise CheckError("accepted")


def run(logins: Sequence[Login], settings: Settings, args: argparse.Namespace) -> Report:
    report = Report(login.password for login in logins)
    already_sent: set[str] = set()
    negative = args.negative
    for login in logins:
        print(f"\n== {login.name}")
        try:
            if settings.smtp:
                test_smtp(report, settings.smtp, login, settings, args, already_sent)
            if settings.pop3:
                test_pop3(report, settings.pop3, login, settings, args)
        except Refused:
            report.skip("other checks", "not retrying a refused login (account lockout)")
            continue
        if negative:
            # Once per run, whatever the number of logins: they may be the same AD account.
            negative = False
            test_wrong_password(report, settings, login, args)
    if negative:
        report.skip("wrong password", "no login was accepted")
    return report


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Test a running ewsgw over POP3 and SMTP. Read-only unless --send-self is "
        "given. Reads LOGIN<TAB>PASSWORD lines from standard input, or prompts on a terminal.",
    )
    p.add_argument(
        "-c",
        "--config",
        type=Path,
        help="ewsgw's config file, for the hosts and ports (default: same as ewsgw)",
    )
    p.add_argument("--pop3", type=parse_address, metavar="HOST:PORT", help="override the config")
    p.add_argument("--smtp", type=parse_address, metavar="HOST:PORT", help="override the config")
    p.add_argument("--retr", action="store_true", help="also fetch the newest message in full")
    p.add_argument(
        "--send-self", action="store_true", help="send one small test message to your own address"
    )
    p.add_argument(
        "--address",
        help="your own address, if it is neither the login nor in the config",
    )
    p.add_argument(
        "--negative",
        action="store_true",
        help="also try a wrong password, once per protocol (counts towards account lockout)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=180,
        metavar="SECONDS",
        help="for each reply (default: %(default)s, more than ewsgw's Exchange timeout)",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        settings = load_settings(args.config or default_config_path(), args.pop3, args.smtp)
        try:
            logins = prompt_logins() if sys.stdin.isatty() else parse_logins(sys.stdin)
        except UnicodeDecodeError:
            raise UsageError("standard input is not valid text in this locale") from None
        except EOFError:
            raise UsageError("cancelled") from None
        if not logins:
            raise UsageError("no logins given")
        if not (settings.pop3 or settings.smtp):
            raise UsageError("both POP3 and SMTP are disabled in the config")
    except UsageError as e:
        print(f"live_test: {e}", file=sys.stderr)
        return EXIT_USAGE

    report = run(logins, settings, args)
    print(f"\n{report.passed} passed, {report.failed} failed, {report.skipped} skipped")
    return EXIT_FAILED if report.failed else EXIT_OK


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
