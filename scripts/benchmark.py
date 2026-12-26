"""Đo overhead trên dữ liệu TỔNG HỢP: chạy trực tiếp so với gọi qua MCP (stdio)."""
import asyncio
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

FAKE = Path(__file__).parent.parent / "tests" / "fake_waybackurls.py"
RUNS = 20


def med(values):
    return statistics.median(values) * 1000


async def main():
    print("| Số dòng | Trực tiếp (ms) | Qua MCP, không cache (ms) | Có cache (ms) | URL sau xử lý |")
    print("|---|---|---|---|---|")
    for n in (1000, 10000, 50000):
        tmp = Path(tempfile.mkdtemp())
        fake = tmp / f"fake_{n}"
        fake.write_text(FAKE.read_text())
        fake.chmod(0o755)
        direct = []
        for _ in range(RUNS):
            t = time.perf_counter()
            subprocess.run([str(fake), "lab.example"], capture_output=True, check=True)
            direct.append(time.perf_counter() - t)
        results = {}
        for ttl in (0, 600):
            policy = tmp / "p.yaml"
            policy.write_text(
                "allowlist: [{domain: lab.example}]\nroles: {analyst: [discover_historical_urls]}\n"
                f"limits: {{rate_limit: 1000, cache_ttl: {ttl}}}\n")
            env = {**os.environ, "WBMCP_POLICY": str(policy), "WBMCP_AUDIT": str(tmp / "a.jsonl"),
                   "WBMCP_BINARY": str(fake), "WBMCP_ROLE": "analyst"}
            params = StdioServerParameters(command=sys.executable, args=["-m", "waybackurls_mcp.server"], env=env)
            async with Client(stdio_client(params)) as client:
                times = []
                for i in range(RUNS + 1):
                    t = time.perf_counter()
                    r = await client.call_tool("discover_historical_urls", {"domain": "lab.example"})
                    if i:  # bỏ lần khởi động
                        times.append(time.perf_counter() - t)
                    assert not r.is_error
                results[ttl] = (times, r.structured_content["processing"]["unique"])
        print(f"| {n} | {med(direct):.1f} | {med(results[0][0]):.1f} | {med(results[600][0]):.1f} | {results[0][1]} |")


asyncio.run(main())
