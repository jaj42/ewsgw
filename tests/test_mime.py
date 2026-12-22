"""Bcc injection for envelope-only recipients."""

from __future__ import annotations

from ewsgw.backend.mime import add_hidden_recipients, visible_recipients

BASE = (
    b"From: me@example.org\r\n"
    b"To: Alice <alice@example.org>, bob@example.org\r\n"
    b"Cc: =?utf-8?q?Ch=C3=A9?= <carol@example.org>\r\n"
    b"Subject: hi\r\n"
    b"\r\n"
    b"body\r\n"
    b"Bcc: not-a-header@example.org\r\n"
)


def test_visible_recipients() -> None:
    assert visible_recipients(BASE) == {
        "alice@example.org",
        "bob@example.org",
        "carol@example.org",
    }


def test_all_visible_is_unchanged() -> None:
    rcpts = ["ALICE@example.org", "bob@example.org", "carol@example.org"]
    assert add_hidden_recipients(BASE, rcpts) is BASE


def test_new_bcc_header_ends_header_block() -> None:
    out = add_hidden_recipients(BASE, ["alice@example.org", "dave@example.org", "eve@x.org"])
    head, _, body = out.partition(b"\r\n\r\n")
    assert head.endswith(b"Subject: hi\r\nBcc: dave@example.org,\r\n eve@x.org")
    assert body == b"body\r\nBcc: not-a-header@example.org\r\n"
    assert visible_recipients(out) >= {"dave@example.org", "eve@x.org"}


def test_duplicates_added_once() -> None:
    out = add_hidden_recipients(BASE, ["dave@example.org", "Dave@Example.org"])
    assert out.count(b"dave@example.org") + out.count(b"Dave@Example.org") == 1


def test_existing_bcc_is_extended() -> None:
    raw = b"To: a@x.org\r\nBcc: b@x.org,\r\n c@x.org\r\nSubject: s\r\n\r\nbody\r\n"
    out = add_hidden_recipients(raw, ["a@x.org", "d@x.org"])
    assert out == (
        b"To: a@x.org\r\nBcc: b@x.org,\r\n c@x.org,\r\n d@x.org\r\nSubject: s\r\n\r\nbody\r\n"
    )
    assert out.lower().count(b"bcc:") == 1


def test_empty_bcc_is_filled() -> None:
    raw = b"To: a@x.org\r\nBcc: \r\n\r\nbody\r\n"
    assert add_hidden_recipients(raw, ["d@x.org"]) == b"To: a@x.org\r\nBcc: d@x.org\r\n\r\nbody\r\n"


def test_lf_line_endings_are_kept() -> None:
    raw = b"To: a@x.org\nSubject: s\n\nbody\n"
    assert add_hidden_recipients(raw, ["d@x.org"]) == (
        b"To: a@x.org\nSubject: s\nBcc: d@x.org\n\nbody\n"
    )


def test_headers_only() -> None:
    assert add_hidden_recipients(b"To: a@x.org", ["d@x.org"]) == b"To: a@x.org\r\nBcc: d@x.org\r\n"
    assert add_hidden_recipients(b"To: a@x.org\r\n", ["d@x.org"]) == (
        b"To: a@x.org\r\nBcc: d@x.org\r\n"
    )


def test_no_headers() -> None:
    assert add_hidden_recipients(b"\r\nbody\r\n", ["d@x.org"]) == b"Bcc: d@x.org\r\n\r\nbody\r\n"
