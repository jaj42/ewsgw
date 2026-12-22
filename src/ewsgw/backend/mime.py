"""Raw-message helpers shared by back ends.

Messages are edited as bytes, without parsing and re-serializing them, so
signatures, encodings and line endings stay exactly as the client sent them.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from email.parser import BytesHeaderParser
from email.policy import compat32
from email.utils import getaddresses

__all__ = ["add_hidden_recipients", "visible_recipients"]

_HEADER_END_RE = re.compile(rb"\r?\n\r?\n")
_BCC_RE = re.compile(rb"^bcc[ \t]*:[^\r\n]*(?:\r?\n[ \t][^\r\n]*)*", re.IGNORECASE | re.MULTILINE)
_RECIPIENT_HEADERS = ("to", "cc", "bcc")


def visible_recipients(raw: bytes) -> set[str]:
    """The lower-cased addresses in the To, Cc and Bcc headers of a message."""
    headers = BytesHeaderParser(policy=compat32).parsebytes(raw)
    values = [str(v) for name in _RECIPIENT_HEADERS for v in headers.get_all(name, [])]
    return {addr.lower() for _, addr in getaddresses(values) if addr}


def add_hidden_recipients(raw: bytes, rcpt_to: Sequence[str]) -> bytes:
    """Add the envelope recipients missing from To/Cc/Bcc to the Bcc header.

    Exchange delivers a MIME message to the recipients named in its headers,
    not to the SMTP envelope, so a recipient that is only in RCPT TO (a Bcc the
    client already removed, a mailing-list expansion) would be lost. Like
    davmail, add them as Bcc. An existing Bcc header is extended (RFC 5322
    allows only one); otherwise a new one ends the header block. The rest of the
    message is left untouched.
    """
    visible = visible_recipients(raw)
    missing: list[str] = []
    for addr in rcpt_to:
        key = addr.lower()
        if key not in visible:
            visible.add(key)
            missing.append(addr)
    if not missing:
        return raw

    eol = b"\n" if b"\n" in raw and b"\r\n" not in raw else b"\r\n"
    addrs = (b"," + eol + b" ").join(a.encode() for a in missing)

    if raw.startswith((b"\r\n", b"\n")):  # no headers at all
        return b"Bcc: " + addrs + eol + raw
    m = _HEADER_END_RE.search(raw)
    if m is not None:
        head, rest = raw[: m.start()], raw[m.start() :]
    else:  # headers only, no body
        head = raw.rstrip(b"\r\n")
        rest = raw[len(head) :] or eol

    bcc = _BCC_RE.search(head)
    if bcc is None:
        head += eol + b"Bcc: " + addrs
    else:
        has_value = bcc.group(0).partition(b":")[2].strip() != b""
        sep = b"," + eol + b" " if has_value else b" "
        head = head[: bcc.end()].rstrip(b" \t") + sep + addrs + head[bcc.end() :]
    return head + rest
