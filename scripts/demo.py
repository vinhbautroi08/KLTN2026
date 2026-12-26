"""Demo trên dòng lệnh: gọi 4 MCP Tools mà không cần Claude hay mô hình AI nào."""
import asyncio
import json
import os
import sys
from pathlib import Path

from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent
TOOLS = {"1": "get_url_statistics", "2": "discover_historical_urls",
         "3": "filter_urls", "4": "find_api_endpoints"}


async def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    env = {"WBMCP_POLICY": str(ROOT / "config" / "policy.yaml"),
           "WBMCP_AUDIT": str(ROOT / "logs" / "audit.jsonl"),
           "WBMCP_BINARY": str(ROOT / ("waybackurls.exe" if os.name == "nt" else "waybackurls")),
           "WBMCP_ROLE": "analyst",
           **os.environ}
    params = StdioServerParameters(command=sys.executable, args=["-m", "waybackurls_mcp.server"],
                                   env=env, cwd=str(ROOT))
    async with Client(stdio_client(params)) as client:
        while True:
            print("\n1) Thống kê  2) Liệt kê URL  3) Lọc theo đuôi file  4) Tìm API  0) Thoát")
            choice = input("Chọn: ").strip()
            if choice == "0":
                return
            if choice not in TOOLS:
                continue
            args = {"domain": input("Domain: ").strip()}
            if choice == "3":
                args["extension"] = input("Đuôi file (vd php): ").strip()
            if choice != "1":
                args["limit"] = 20
            print("Đang truy vấn...")
            result = await client.call_tool(TOOLS[choice], args)
            text = result.content[0].text
            if result.is_error:
                print("BỊ TỪ CHỐI / LỖI:", text)
                continue
            data = json.loads(text)
            print("Nguồn:", data["source"], "| trạng thái:", data["source_status"])
            if data.get("warning"):
                print("CẢNH BÁO:", data["warning"])
            print("Xử lý:", data["processing"])
            if "statistics" in data:
                print(json.dumps(data["statistics"], indent=2, ensure_ascii=False))
            else:
                print(f"Tổng {data['total']} URL, hiển thị {len(data['urls'])}:")
                print("\n".join(data["urls"]))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, EOFError):
        pass
