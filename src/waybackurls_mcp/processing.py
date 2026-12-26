"""Chuẩn hóa, lọc ngoài phạm vi, loại trùng, che tham số nhạy cảm, thống kê."""
import posixpath
import re
from collections import Counter
from urllib.parse import urlsplit, urlunsplit

SENSITIVE = re.compile(r"token|key|secret|pass|pwd|auth|session|sig|email", re.I)
API = re.compile(r"(^|/)(api|rest|graphql|v\d+)(/|$)|\.(json|xml)$|(^|/)(swagger|openapi)", re.I)


def normalize(url: str):
    url = url.strip()
    if not url or len(url) > 2048 or any(c.isspace() or not c.isprintable() for c in url):
        return None
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError:
        return None
    scheme, host = p.scheme.lower(), (p.hostname or "").rstrip(".")
    if scheme not in ("http", "https") or not host:
        return None
    netloc = host if port in (None, 80 if scheme == "http" else 443) else f"{host}:{port}"
    pairs = []
    for part in sorted(x for x in p.query.split("&") if x):
        name, eq, value = part.partition("=")
        if eq and value and SENSITIVE.search(name):
            value = "REDACTED"
        pairs.append(name + eq + value)
    # userinfo (user:pass@) và fragment bị loại bỏ
    return urlunsplit((scheme, netloc, p.path or "/", "&".join(pairs), ""))


def process(lines, domain, include_subdomains):
    seen, invalid, out_of_scope, duplicates = {}, 0, 0, 0
    for line in lines:
        url = normalize(line)
        if url is None:
            invalid += 1
            continue
        host = urlsplit(url).hostname
        if not (host == domain or include_subdomains and host.endswith("." + domain)):
            out_of_scope += 1
            continue
        key = url.split("://", 1)[1]  # http và https tính là một
        if key in seen:
            duplicates += 1
            if url.startswith("https://"):
                seen[key] = url
            continue
        seen[key] = url
    report = {"raw": len(lines), "unique": len(seen), "duplicates": duplicates,
              "invalid": invalid, "out_of_scope": out_of_scope}
    return sorted(seen.values()), report


def extension_of(url):
    return posixpath.splitext(urlsplit(url).path)[1].lower().removeprefix(".")


def filter_extension(urls, ext):
    return [u for u in urls if extension_of(u) == ext]


def api_endpoints(urls):
    return [u for u in urls if API.search(urlsplit(u).path)]


def statistics(urls):
    return {
        "total": len(urls),
        "extensions": dict(Counter(extension_of(u) or "(none)" for u in urls).most_common(10)),
        "hosts": dict(Counter(urlsplit(u).hostname for u in urls).most_common(10)),
        "with_query": sum(1 for u in urls if urlsplit(u).query),
        "api_like": len(api_endpoints(urls)),
    }
