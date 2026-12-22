"""A tiny fake EWS server, so the real exchangelib code paths run in tests.

It speaks just enough SOAP for what `ewsgw.backend.ews` does: version probing
(ConvertId), ResolveNames, GetFolder, FindItem, GetItem, UpdateItem,
DeleteItem and CreateItem. HTTP Basic auth only. Every request is recorded in
``StubEws.calls`` (operation names) and ``StubEws.requests`` (operation
elements) so tests can assert on what exchangelib actually sends.

What this proves: our calls into exchangelib produce the intended EWS requests
(delete type, message disposition, saved-item folder, Bcc in the MIME, item
ids/changekeys) and our code handles the parsed results and error codes.
What it does not prove: that real Exchange replies look like these. The reply
shapes follow exchangelib's own test fixtures and the EWS schema, but only a
live run (``ewsgw --check --user LOGIN``, poplib, swaks) validates them.
"""

from __future__ import annotations

import base64
import threading
import xml.etree.ElementTree as ET
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from xml.sax.saxutils import escape

S = "http://schemas.xmlsoap.org/soap/envelope/"
M = "http://schemas.microsoft.com/exchange/services/2006/messages"
T = "http://schemas.microsoft.com/exchange/services/2006/types"

HEADER = (
    '<s:Header><h:ServerVersionInfo xmlns:h="' + T + '" MajorVersion="15" MinorVersion="1" '
    'MajorBuildNumber="2507" MinorBuildNumber="6" Version="V2017_07_11"/></s:Header>'
)


@dataclass
class StubItem:
    id: str
    raw: bytes
    changekey: str = "CK0"
    is_read: bool = False


@dataclass
class StubSent:
    mime: bytes
    disposition: str
    saved_folder: str | None


@dataclass
class StubMailbox:
    login: str
    password: str
    email: str
    inbox: list[StubItem] = field(default_factory=list)
    trash: list[StubItem] = field(default_factory=list)
    sent: list[StubSent] = field(default_factory=list)
    _n: int = 0

    def add(self, raw: bytes) -> StubItem:
        self._n += 1
        item = StubItem(id=f"AAMkAD{self.login}{self._n:04d}" + "Q" * 120, raw=raw)
        self.inbox.append(item)
        return item


class StubEws:
    def __init__(self) -> None:
        self.mailboxes: dict[str, StubMailbox] = {}
        #: Extra ResolveNames entries: query -> addresses.
        self.directory: dict[str, list[str]] = {}
        self.calls: list[str] = []
        self.requests: list[tuple[str, ET.Element]] = []
        self.fail_ops: dict[str, str] = {}  # operation -> response code
        self.http_status: int | None = None  # force e.g. 500 for every request
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None

    def add_mailbox(self, login: str, password: str, email: str) -> StubMailbox:
        mb = StubMailbox(login, password, email)
        self.mailboxes[login] = mb
        return mb

    @property
    def url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/EWS/Exchange.asmx"

    def count(self, op: str) -> int:
        return self.calls.count(op)

    def last(self, op: str) -> ET.Element:
        return next(e for n, e in reversed(self.requests) if n == op)

    # --- request handling ---------------------------------------------------

    def handle(self, login: str, body: bytes) -> tuple[int, bytes]:
        if self.http_status is not None:
            return self.http_status, b"boom"
        mb = self.mailboxes[login]
        root = ET.fromstring(body)
        op_elem = root.find(f"{{{S}}}Body")
        assert op_elem is not None
        op = op_elem[0]
        name = op.tag.split("}")[1]
        with self._lock:
            self.calls.append(name)
            self.requests.append((name, op))
            if name in self.fail_ops:
                return 200, _envelope(name, [_error(name, self.fail_ops[name])])
            handler = getattr(self, f"op_{name}", None)
            if handler is None:
                return 500, f"stub: unsupported operation {name}".encode()
            return 200, _envelope(name, handler(mb, op))

    def op_ConvertId(self, mb: StubMailbox, op: ET.Element) -> list[str]:
        return [_error("ConvertId", "ErrorInvalidIdMalformed")]

    def op_ResolveNames(self, mb: StubMailbox, op: ET.Element) -> list[str]:
        entry = op.find(f"{{{M}}}UnresolvedEntry")
        query = (entry.text or "") if entry is not None else ""
        addrs = self.directory.get(query)
        if addrs is None:
            addrs = [m.email for m in self.mailboxes.values() if m.login.split("@")[0] == query]
        if not addrs:
            return [_error("ResolveNames", "ErrorNameResolutionNoResults")]
        resolutions = "".join(
            f"<t:Resolution><t:Mailbox><t:Name>{escape(a)}</t:Name>"
            f"<t:EmailAddress>{escape(a)}</t:EmailAddress><t:RoutingType>SMTP</t:RoutingType>"
            "<t:MailboxType>Mailbox</t:MailboxType></t:Mailbox></t:Resolution>"
            for a in addrs
        )
        cls, code = (
            ("Warning", "ErrorNameResolutionMultipleResults")
            if len(addrs) > 1
            else (
                "Success",
                "NoError",
            )
        )
        return [
            f'<m:ResolveNamesResponseMessage ResponseClass="{cls}">'
            f"<m:ResponseCode>{code}</m:ResponseCode>"
            f'<m:ResolutionSet TotalItemsInView="{len(addrs)}" IncludesLastItemInRange="true">'
            f"{resolutions}</m:ResolutionSet></m:ResolveNamesResponseMessage>"
        ]

    def op_GetFolder(self, mb: StubMailbox, op: ET.Element) -> list[str]:
        out = []
        for fid in op.iter(f"{{{T}}}DistinguishedFolderId"):
            box = fid.find(f"{{{T}}}Mailbox/{{{T}}}EmailAddress")
            if box is not None and box.text != mb.email:
                out.append(_error("GetFolder", "ErrorNonExistentMailbox"))
                continue
            name = fid.get("Id", "")
            out.append(
                '<m:GetFolderResponseMessage ResponseClass="Success">'
                "<m:ResponseCode>NoError</m:ResponseCode><m:Folders>"
                f'<t:Folder><t:FolderId Id="F-{name}" ChangeKey="FCK"/>'
                f"<t:FolderClass>IPF.Note</t:FolderClass><t:DisplayName>{name}</t:DisplayName>"
                "<t:TotalCount>0</t:TotalCount><t:ChildFolderCount>0</t:ChildFolderCount>"
                "<t:UnreadCount>0</t:UnreadCount></t:Folder>"
                "</m:Folders></m:GetFolderResponseMessage>"
            )
        return out

    def op_FindItem(self, mb: StubMailbox, op: ET.Element) -> list[str]:
        view = op.find(f"{{{M}}}IndexedPageItemView")
        offset = int(view.get("Offset", "0")) if view is not None else 0
        limit = int(view.get("MaxEntriesReturned", "1000")) if view is not None else 1000
        page = mb.inbox[offset : offset + limit]
        last = offset + len(page) >= len(mb.inbox)
        items = "".join(
            f'<t:Message><t:ItemId Id="{i.id}" ChangeKey="{i.changekey}"/>'
            f"<t:Size>{len(i.raw) + 100}</t:Size></t:Message>"
            for i in page
        )
        return [
            '<m:FindItemResponseMessage ResponseClass="Success">'
            "<m:ResponseCode>NoError</m:ResponseCode>"
            f'<m:RootFolder IndexedPagingOffset="{offset + len(page)}" '
            f'TotalItemsInView="{len(mb.inbox)}" IncludesLastItemInRange="{str(last).lower()}">'
            f"<t:Items>{items}</t:Items></m:RootFolder></m:FindItemResponseMessage>"
        ]

    def _find(self, mb: StubMailbox, iid: ET.Element) -> StubItem | None:
        return next((i for i in mb.inbox if i.id == iid.get("Id")), None)

    def op_GetItem(self, mb: StubMailbox, op: ET.Element) -> list[str]:
        out = []
        for iid in op.iter(f"{{{T}}}ItemId"):
            item = self._find(mb, iid)
            if item is None:
                out.append(_error("GetItem", "ErrorItemNotFound"))
                continue
            mime = base64.b64encode(item.raw).decode()
            out.append(
                '<m:GetItemResponseMessage ResponseClass="Success">'
                "<m:ResponseCode>NoError</m:ResponseCode><m:Items>"
                f'<t:Message><t:MimeContent CharacterSet="UTF-8">{mime}</t:MimeContent>'
                f'<t:ItemId Id="{item.id}" ChangeKey="{item.changekey}"/></t:Message>'
                "</m:Items></m:GetItemResponseMessage>"
            )
        return out

    def op_UpdateItem(self, mb: StubMailbox, op: ET.Element) -> list[str]:
        out = []
        for change in op.iter(f"{{{T}}}ItemChange"):
            iid = change.find(f"{{{T}}}ItemId")
            item = self._find(mb, iid) if iid is not None else None
            if item is None:
                out.append(_error("UpdateItem", "ErrorItemNotFound"))
                continue
            for read in change.iter(f"{{{T}}}IsRead"):
                item.is_read = read.text in ("true", "1")
            item.changekey = f"CK{int(item.changekey[2:]) + 1}"
            out.append(
                '<m:UpdateItemResponseMessage ResponseClass="Success">'
                "<m:ResponseCode>NoError</m:ResponseCode><m:Items>"
                f'<t:Message><t:ItemId Id="{item.id}" ChangeKey="{item.changekey}"/></t:Message>'
                "</m:Items><m:ConflictResults><t:Count>0</t:Count></m:ConflictResults>"
                "</m:UpdateItemResponseMessage>"
            )
        return out

    def op_DeleteItem(self, mb: StubMailbox, op: ET.Element) -> list[str]:
        assert op.get("DeleteType") == "MoveToDeletedItems"
        out = []
        for iid in op.iter(f"{{{T}}}ItemId"):
            item = self._find(mb, iid)
            if item is None:
                out.append(_error("DeleteItem", "ErrorItemNotFound"))
                continue
            mb.inbox.remove(item)
            mb.trash.append(item)
            out.append(
                '<m:DeleteItemResponseMessage ResponseClass="Success">'
                "<m:ResponseCode>NoError</m:ResponseCode></m:DeleteItemResponseMessage>"
            )
        return out

    def op_CreateItem(self, mb: StubMailbox, op: ET.Element) -> list[str]:
        mime = op.find(f".//{{{T}}}MimeContent")
        assert mime is not None
        saved = op.find(f"{{{M}}}SavedItemFolderId/{{{T}}}DistinguishedFolderId")
        if saved is None:
            saved = op.find(f"{{{M}}}SavedItemFolderId/{{{T}}}FolderId")
        mb.sent.append(
            StubSent(
                mime=base64.b64decode(mime.text or ""),
                disposition=op.get("MessageDisposition", ""),
                saved_folder=None if saved is None else saved.get("Id"),
            )
        )
        return [
            '<m:CreateItemResponseMessage ResponseClass="Success">'
            "<m:ResponseCode>NoError</m:ResponseCode><m:Items/></m:CreateItemResponseMessage>"
        ]

    # --- server lifecycle ---------------------------------------------------

    @contextmanager
    def running(self) -> Generator[StubEws]:
        stub = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                login = _basic_login(self.headers.get("Authorization"), stub)
                if login is None:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="stub"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                status, data = stub.handle(login, body)
                self.send_response(status)
                self.send_header("Content-Type", "text/xml; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        thread.start()
        try:
            yield self
        finally:
            self._server.shutdown()
            self._server.server_close()


def _basic_login(header: str | None, stub: StubEws) -> str | None:
    if not header or not header.startswith("Basic "):
        return None
    login, _, password = base64.b64decode(header[6:]).decode().partition(":")
    mb = stub.mailboxes.get(login)
    if mb is None or mb.password != password:
        return None
    return login


def _error(op: str, code: str) -> str:
    return (
        f'<m:{op}ResponseMessage ResponseClass="Error">'
        f"<m:MessageText>{code}</m:MessageText><m:ResponseCode>{code}</m:ResponseCode>"
        f"<m:DescriptiveLinkKey>0</m:DescriptiveLinkKey></m:{op}ResponseMessage>"
    )


def _envelope(op: str, messages: list[str]) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<s:Envelope xmlns:s="{S}" xmlns:m="{M}" xmlns:t="{T}">{HEADER}<s:Body>'
        f"<m:{op}Response><m:ResponseMessages>{''.join(messages)}</m:ResponseMessages>"
        f"</m:{op}Response></s:Body></s:Envelope>"
    ).encode()
