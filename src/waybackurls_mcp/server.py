"""MCP Server (stdio) công bố 4 tool. Cấu hình qua biến môi trường."""
import os
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .adapter import UpstreamError
from .audit import AuditLog
from .security import Denied, Policy
from .service import Service

mcp = MCPServer("waybackurls")
_service = None


def service():
    global _service
    if _service is None:
        _service = Service(
            Policy.load(os.environ.get("WBMCP_POLICY", "config/policy.yaml")),
            AuditLog(os.environ.get("WBMCP_AUDIT", "logs/audit.jsonl")),
            os.environ.get("WBMCP_BINARY", "waybackurls"),
            os.environ.get("WBMCP_ROLE", "viewer"),
        )
    return _service


async def _call(tool, domain, **kw):
    try:
        return await service().handle(tool, domain, **kw)
    except (Denied, UpstreamError) as e:
        raise ToolError(str(e)) from None


@mcp.tool()
async def discover_historical_urls(domain: str, limit: int = 50, offset: int = 0) -> dict[str, Any]:
    """Liệt kê URL lịch sử của một domain được cấp phép (có phân trang)."""
    return await _call("discover_historical_urls", domain, limit=limit, offset=offset)


@mcp.tool()
async def find_api_endpoints(domain: str, limit: int = 50, offset: int = 0) -> dict[str, Any]:
    """Tìm URL lịch sử có dạng API (/api, /v1, graphql, swagger, .json, .xml)."""
    return await _call("find_api_endpoints", domain, limit=limit, offset=offset)


@mcp.tool()
async def filter_urls(domain: str, extension: str, limit: int = 50, offset: int = 0) -> dict[str, Any]:
    """Lọc URL lịch sử theo phần mở rộng tệp, ví dụ js, php, env."""
    return await _call("filter_urls", domain, extension=extension, limit=limit, offset=offset)


@mcp.tool()
async def get_url_statistics(domain: str) -> dict[str, Any]:
    """Thống kê tổng số URL, loại tệp, subdomain, số URL có tham số."""
    return await _call("get_url_statistics", domain)


def main():
    service()  # lỗi cấu hình phải lộ ra ngay khi khởi động
    mcp.run()


if __name__ == "__main__":
    main()
