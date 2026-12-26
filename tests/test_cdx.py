"""Kiểm thử nguồn CDX bằng máy chủ HTTP giả chạy cục bộ."""
import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from waybackurls_mcp import adapter
from waybackurls_mcp.audit import AuditLog
from waybackurls_mcp.security import Policy
from waybackurls_mcp.service import Service

REPLY = {}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = REPLY["body"]
        self.send_response(REPLY["code"])
        self.send_header("Content-Type", REPLY["type"])
        self.send_header("Content-Length", str(len(body) + REPLY["missing"]))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def server(monkeypatch):
    for name in ("http_proxy", "HTTP_PROXY"):
        monkeypatch.delenv(name, raising=False)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(adapter, "CDX_URL", f"http://127.0.0.1:{srv.server_port}/cdx")
    REPLY.update(code=200, type="text/plain", body=b"", missing=0)
    yield srv
    srv.shutdown()
    srv.server_close()


def run(tmp_path, **kw):
    policy = Policy({"lab.example": False}, {"analyst": {"get_url_statistics"}}, source="cdx", **kw)
    service = Service(policy, AuditLog(tmp_path / "a.jsonl"), "unused", "analyst")
    return asyncio.run(service.handle("get_url_statistics", "lab.example"))


def test_data(server, tmp_path):
    REPLY["body"] = b"http://lab.example/a.php\nhttp://evil.test/x\n"
    out = run(tmp_path)
    assert out["source_status"] == "ok" and out["statistics"]["total"] == 1


def test_no_data(server, tmp_path):
    out = run(tmp_path)
    assert out["source_status"] == "no_data" and "warning" not in out


@pytest.mark.parametrize("change, code", [
    ({"code": 429}, "UPSTREAM_HTTP_429"),
    ({"code": 503}, "UPSTREAM_HTTP_503"),
    ({"type": "text/html", "body": b"<html>"}, "BAD_OUTPUT"),
    ({"body": b"http://lab.example/a\n", "missing": 100}, "UPSTREAM_INCOMPLETE"),
])
def test_source_errors(server, tmp_path, change, code):
    REPLY.update(change)
    with pytest.raises(adapter.UpstreamError, match=code):
        run(tmp_path)


def test_unreachable(tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "CDX_URL", "http://127.0.0.1:1/cdx")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    with pytest.raises(adapter.UpstreamError, match="UPSTREAM_UNREACHABLE|TIMEOUT"):
        run(tmp_path, timeout=2)


def test_truncated(server, tmp_path):
    REPLY["body"] = b"".join(b"http://lab.example/%d\n" % i for i in range(5))
    out = run(tmp_path, max_lines=3)
    assert out["source_truncated"] is True and out["statistics"]["total"] == 3
