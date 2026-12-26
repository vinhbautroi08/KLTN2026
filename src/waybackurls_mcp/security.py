"""Lớp bảo mật: kiểm tra đầu vào, Allowlist, phân quyền, giới hạn tần suất."""
import ipaddress
import os
import re
import time
from collections import deque
from dataclasses import dataclass

import yaml

LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
EXTENSION = re.compile(r"[a-z0-9]{1,10}")


class Denied(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


def normalize_domain(value: str) -> str:
    """Chỉ nhận tên miền trần. Không tự cắt scheme/path để tránh diễn giải sai ý đồ."""
    if not isinstance(value, str) or not value or len(value) > 253:
        raise Denied("INVALID_DOMAIN", "domain rỗng hoặc quá dài")
    domain = value.lower().removesuffix(".")
    labels = domain.split(".")
    if not domain.isascii() or len(labels) < 2 or not all(LABEL.fullmatch(x) for x in labels):
        raise Denied("INVALID_DOMAIN", "chỉ nhận tên miền dạng example.com")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise Denied("INVALID_DOMAIN", "không nhận địa chỉ IP")
    if labels[-1].isdigit():
        raise Denied("INVALID_DOMAIN", "TLD không hợp lệ")
    return domain


def check_extension(value: str) -> str:
    ext = value.lower().removeprefix(".") if isinstance(value, str) else ""
    if not EXTENSION.fullmatch(ext):
        raise Denied("INVALID_PARAMETER", "extension chỉ gồm 1-10 ký tự chữ/số")
    return ext


@dataclass
class Policy:
    allowlist: dict  # domain -> có cho phép subdomain không
    roles: dict      # role -> tập tool được dùng
    max_results: int = 200
    max_lines: int = 50_000
    timeout: float = 60.0
    rate_limit: int = 5
    rate_window: float = 60.0
    cache_ttl: float = 600.0
    source: str = "waybackurls"

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        allow = {}
        for item in raw.get("allowlist", []):
            allow[normalize_domain(item["domain"])] = item.get("include_subdomains") is True
        roles = {k: set(v) for k, v in raw.get("roles", {}).items()}
        source = os.environ.get("WBMCP_SOURCE") or raw.get("source", "waybackurls")
        if source not in ("waybackurls", "cdx"):
            raise ValueError("source phải là 'waybackurls' hoặc 'cdx'")
        return cls(allowlist=allow, roles=roles, source=source, **raw.get("limits", {}))

    def authorize(self, role: str, tool: str):
        if tool not in self.roles.get(role, set()):
            raise Denied("FORBIDDEN_TOOL", f"vai trò '{role}' không được dùng {tool}")

    def scope(self, domain: str) -> bool:
        """Trả về include_subdomains nếu domain được phép, ngược lại từ chối."""
        if domain in self.allowlist:
            return self.allowlist[domain]
        for root, subs in self.allowlist.items():
            if subs and domain.endswith("." + root):
                return True
        raise Denied("OUT_OF_SCOPE", f"{domain} không nằm trong Allowlist")


class RateLimiter:
    """Cửa sổ trượt, áp dụng cho số lần thực sự gọi ra nguồn dữ liệu."""

    def __init__(self, limit, window, clock=time.monotonic):
        self.limit, self.window, self.clock = limit, window, clock
        self.calls = deque()

    def acquire(self):
        now = self.clock()
        while self.calls and now - self.calls[0] >= self.window:
            self.calls.popleft()
        if len(self.calls) >= self.limit:
            raise Denied("RATE_LIMITED", f"tối đa {self.limit} truy vấn mỗi {self.window:g} giây")
        self.calls.append(now)
