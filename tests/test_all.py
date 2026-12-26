import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

from waybackurls_mcp import processing
from waybackurls_mcp.adapter import UpstreamError
from waybackurls_mcp.audit import AuditLog, verify
from waybackurls_mcp.security import Denied, Policy, RateLimiter, normalize_domain
from waybackurls_mcp.service import Service

ROOT = Path(__file__).parent
FAKE = str(ROOT / "fake_waybackurls.py")
ALL = {"discover_historical_urls", "find_api_endpoints", "filter_urls", "get_url_statistics"}


def make(tmp_path, role="analyst", binary=FAKE, **kw):
    policy = Policy(allowlist={"lab.example": False}, roles={"analyst": ALL, "viewer": {"get_url_statistics"}}, **kw)
    return Service(policy, AuditLog(tmp_path / "a.jsonl"), binary, role)


def run(svc, tool="discover_historical_urls", domain="lab.example", **kw):
    return asyncio.run(svc.handle(tool, domain, **kw))


@pytest.mark.parametrize("bad", ["", "localhost", "127.0.0.1", "-no-subs", "lab.example/path",
                                 "http://lab.example", "lab.example;id", "lab.example\n", "*.lab.example",
                                 "lab.example evil.test", "läb.example", "a" * 300 + ".com"])
def test_invalid_domain(bad):
    with pytest.raises(Denied):
        normalize_domain(bad)


@pytest.mark.parametrize("domain", ["evil.test", "lab.example.evil.test", "evillab.example", "dev.lab.example"])
def test_out_of_scope(tmp_path, domain):
    with pytest.raises(Denied, match="OUT_OF_SCOPE"):
        run(make(tmp_path), domain=domain)


def test_subdomains_only_when_allowed():
    assert Policy({"lab.example": True}, {}).scope("dev.lab.example") is True


def test_role(tmp_path):
    with pytest.raises(Denied, match="FORBIDDEN_TOOL"):
        run(make(tmp_path, role="viewer"))
    assert run(make(tmp_path, role="viewer"), "get_url_statistics")["statistics"]["total"] == 3


@pytest.mark.parametrize("kw", [{"limit": 0}, {"limit": 201}, {"offset": -1}, {"extension": "../x"}])
def test_bad_parameters(tmp_path, kw):
    with pytest.raises(Denied, match="INVALID_PARAMETER"):
        run(make(tmp_path), "filter_urls", **{"extension": "js", **kw})


def test_processing(tmp_path):
    out = run(make(tmp_path))
    assert out["processing"] == {"raw": 7, "unique": 3, "duplicates": 1, "invalid": 1, "out_of_scope": 2}
    assert "https://lab.example/index.php?id=1" in out["urls"]
    assert "abc123" not in json.dumps(out)


def test_filters(tmp_path):
    svc = make(tmp_path)
    assert run(svc, "filter_urls", extension=".JS")["total"] == 1
    assert run(svc, "find_api_endpoints")["total"] == 1


def test_userinfo_removed():
    assert processing.normalize("https://u:p@lab.example/") == "https://lab.example/"


def test_rate_limit_window():
    now = [0]
    limiter = RateLimiter(2, 10, clock=lambda: now[0])
    limiter.acquire()
    limiter.acquire()
    with pytest.raises(Denied):
        limiter.acquire()
    now[0] = 10
    limiter.acquire()


def test_timeout(tmp_path):
    slow = tmp_path / "slow"
    slow.write_text("#!/bin/sh\nexec sleep 5\n")
    slow.chmod(0o755)
    with pytest.raises(UpstreamError, match="TIMEOUT"):
        run(make(tmp_path, binary=str(slow), timeout=0.2))


def test_missing_binary_and_truncation(tmp_path):
    with pytest.raises(UpstreamError, match="BINARY_UNAVAILABLE"):
        run(make(tmp_path, binary="/khong/co"))
    assert run(make(tmp_path, max_lines=3))["source_truncated"] is True


def test_audit_chain_detects_tampering(tmp_path):
    svc = make(tmp_path)
    run(svc)
    with pytest.raises(Denied):
        run(svc, domain="evil.test")
    log = tmp_path / "a.jsonl"
    assert verify(log) == (True, None)
    assert [json.loads(x)["decision"] for x in log.read_text().splitlines()] == ["ALLOW", "DENY"]
    log.write_text(log.read_text().replace('"DENY"', '"ALLOW"'))
    assert verify(log) == (False, 2)


def test_mcp_stdio_end_to_end(tmp_path):
    (tmp_path / "p.yaml").write_text(
        "allowlist: [{domain: lab.example}]\nroles: {analyst: [discover_historical_urls]}\n")
    params = StdioServerParameters(command=sys.executable, args=["-m", "waybackurls_mcp.server"], env={
        **os.environ, "WBMCP_POLICY": str(tmp_path / "p.yaml"), "WBMCP_AUDIT": str(tmp_path / "a.jsonl"),
        "WBMCP_BINARY": FAKE, "WBMCP_ROLE": "analyst"})

    async def go():
        async with Client(stdio_client(params)) as client:
            tools = {t.name for t in (await client.list_tools()).tools}
            ok = await client.call_tool("discover_historical_urls", {"domain": "lab.example"})
            no = await client.call_tool("discover_historical_urls", {"domain": "evil.test"})
            return tools, ok, no

    tools, ok, no = asyncio.run(go())
    assert tools == ALL
    assert not ok.is_error
    assert no.is_error and "OUT_OF_SCOPE" in no.content[0].text
