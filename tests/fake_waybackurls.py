#!/usr/bin/env python3
"""Giả lập waybackurls bằng dữ liệu tổng hợp, không truy cập mạng."""
import os
import sys

domain = sys.argv[-1]
n = int(os.path.basename(sys.argv[0]).split("_")[-1]) if sys.argv[0].split("_")[-1].isdigit() else 0
if n:
    for i in range(n):
        print(f"https://{domain}/p/{i % (n * 4 // 5)}.js?b=2&a=1")
else:
    print(f"http://{domain}/index.php?id=1")
    print(f"https://{domain}:443/index.php?id=1#top")
    print(f"https://{domain}/api/v1/users?token=abc123&page=2")
    print(f"https://{domain}/static/app.js")
    print(f"https://dev.{domain}/config.env")
    print("https://evil.test/steal")
    print("not a url")
