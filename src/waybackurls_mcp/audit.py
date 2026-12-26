"""Nhật ký JSON Lines, móc xích SHA-256 để phát hiện sửa/xóa dòng ở giữa."""
import hashlib
import json
import os
from datetime import datetime, timezone


def _digest(entry):
    return hashlib.sha256(json.dumps(entry, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class AuditLog:
    """Giả định mỗi tệp log chỉ có một tiến trình server ghi."""

    def __init__(self, path):
        self.path, self.prev = str(path), "0" * 64
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    self.prev = json.loads(line)["hash"]

    def write(self, **fields):
        entry = {"time": datetime.now(timezone.utc).isoformat(), **fields, "prev": self.prev}
        entry["hash"] = self.prev = _digest(entry)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def verify(path):
    prev = "0" * 64
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            entry = json.loads(line)
            saved = entry.pop("hash")
            if entry["prev"] != prev or _digest(entry) != saved:
                return False, number
            prev = saved
    return True, None
