"""Gọi binary waybackurls: không qua shell, môi trường tối thiểu, có timeout và trần số dòng."""
import asyncio
import http.client
import os
import time
import urllib.error
import urllib.parse
import urllib.request

CDX_URL = "https://web.archive.org/cdx/search/cdx"
MAX_BYTES = 20_000_000


class UpstreamError(Exception):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code


async def run_waybackurls(binary, domain, include_subdomains, timeout, max_lines):
    args = [] if include_subdomains else ["-no-subs"]
    # Không kế thừa VT_API_KEY, tránh waybackurls gửi domain sang VirusTotal.
    env = {k: os.environ[k] for k in ("PATH", "HTTPS_PROXY", "HTTP_PROXY", "SYSTEMROOT") if k in os.environ}
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, *args, domain, env=env, limit=1 << 20,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError as e:
        raise UpstreamError("BINARY_UNAVAILABLE", "không chạy được waybackurls") from e

    lines, truncated = [], False

    async def read():
        nonlocal truncated
        async for raw in proc.stdout:
            if len(lines) >= max_lines:
                truncated = True
                return
            lines.append(raw.decode("utf-8", "replace").rstrip("\r\n"))

    try:
        await asyncio.wait_for(read(), timeout)
        if not truncated:
            await asyncio.wait_for(proc.wait(), timeout)
    except asyncio.TimeoutError as e:
        raise UpstreamError("TIMEOUT", f"waybackurls quá {timeout:g} giây") from e
    except ValueError as e:
        raise UpstreamError("BAD_OUTPUT", "có dòng kết quả dài bất thường") from e
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    if not truncated and proc.returncode != 0:
        raise UpstreamError("UPSTREAM_FAILED", f"waybackurls thoát mã {proc.returncode}")
    return lines, truncated


def _read_cdx(domain, include_subdomains, timeout, max_lines):
    query = urllib.parse.urlencode({
        "url": domain, "matchType": "domain" if include_subdomains else "host",
        "fl": "original", "collapse": "urlkey", "limit": max_lines + 1})
    request = urllib.request.Request(f"{CDX_URL}?{query}", headers={"User-Agent": "waybackurls-mcp/0.2"})
    deadline = time.monotonic() + timeout
    body = bytearray()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if response.headers.get_content_type() == "text/html":
                raise UpstreamError("BAD_OUTPUT", "Wayback trả về trang HTML thay vì dữ liệu")
            while chunk := response.read1(65536):
                body += chunk
                if time.monotonic() > deadline:
                    raise UpstreamError("TIMEOUT", f"Wayback quá {timeout:g} giây")
                if len(body) > MAX_BYTES:
                    raise UpstreamError("BAD_OUTPUT", "dữ liệu vượt giới hạn kích thước")
            if response.length:  # còn thiếu byte so với Content-Length
                raise UpstreamError("UPSTREAM_INCOMPLETE", "kết nối đứt giữa chừng")
    except urllib.error.HTTPError as e:
        raise UpstreamError(f"UPSTREAM_HTTP_{e.code}", "Wayback trả về mã lỗi HTTP") from e
    except TimeoutError as e:
        raise UpstreamError("TIMEOUT", f"Wayback quá {timeout:g} giây") from e
    except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
        raise UpstreamError("UPSTREAM_UNREACHABLE", "không kết nối được hoặc đứt kết nối") from e
    lines = body.decode("utf-8", "replace").splitlines()
    return lines[:max_lines], len(lines) > max_lines


async def run_cdx(domain, include_subdomains, timeout, max_lines):
    """Gọi thẳng Wayback CDX API: lỗi nguồn được báo ra, không biến thành kết quả rỗng."""
    return await asyncio.to_thread(_read_cdx, domain, include_subdomains, timeout, max_lines)
