"""So sánh hai nguồn trên cùng domain. Vẫn áp dụng Allowlist; không dùng cache."""
import asyncio
import csv
import os
import sys
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from waybackurls_mcp.adapter import UpstreamError
from waybackurls_mcp.audit import AuditLog
from waybackurls_mcp.security import Denied, Policy
from waybackurls_mcp.service import Service

ROOT = Path(__file__).resolve().parent.parent
RUNS, PAUSE = 3, 15  # giây nghỉ giữa các lần để không dồn tải lên nguồn


async def main(domains):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    policy = Policy.load(ROOT / "config" / "policy.yaml")
    binary = os.environ.get("WBMCP_BINARY") or str(
        ROOT / ("waybackurls.exe" if os.name == "nt" else "waybackurls"))
    audit = AuditLog(ROOT / "logs" / "compare-audit.jsonl")
    services = {s: Service(replace(policy, source=s, cache_ttl=0, rate_limit=1000), audit, binary, "analyst")
                for s in ("waybackurls", "cdx")}
    out = ROOT / "logs" / f"compare-{datetime.now():%Y%m%d-%H%M%S}.csv"
    with open(out, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["time_utc", "domain", "source", "run", "status", "unique_urls", "truncated", "seconds"])
        for domain in domains:
            for run in range(1, RUNS + 1):
                for name, service in services.items():
                    start = time.perf_counter()
                    count, truncated = "", ""
                    try:
                        r = await service.handle("get_url_statistics", domain)
                        status, count = r["source_status"], r["statistics"]["total"]
                        truncated = r["source_truncated"]
                    except (Denied, UpstreamError) as e:
                        status = e.code
                    row = [datetime.now(timezone.utc).isoformat(timespec="seconds"), domain, name, run,
                           status, count, truncated, round(time.perf_counter() - start, 2)]
                    writer.writerow(row)
                    f.flush()
                    print(*row[1:], sep=" | ")
                    await asyncio.sleep(PAUSE)
    print("Đã lưu:", out)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Cách dùng: python scripts/compare.py domain1 [domain2 ...]")
    asyncio.run(main(sys.argv[1:]))
