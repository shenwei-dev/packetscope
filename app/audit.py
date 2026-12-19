"""审计日志：记录敏感操作（加载密钥日志、导出对象/HAR、保存数据库等）。"""
from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

__all__ = ["AuditLog"]


class AuditLog:
    """可选落盘的 JSONL 审计日志；path 为 None 时仅保存在内存中。"""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path
        self._entries: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._write_error = ""

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return list(self._entries)

    @property
    def write_error(self) -> str:
        return self._write_error

    def record(self, action: str, detail: str = "", **extra: Any) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "ts": time.time(),
            "time": datetime.now().isoformat(timespec="seconds"),
            "action": action,
            "detail": detail,
        }
        entry.update(extra)
        with self._lock:
            self._entries.append(entry)
            if self.path:
                try:
                    directory = os.path.dirname(os.path.abspath(self.path))
                    if directory:
                        os.makedirs(directory, exist_ok=True)
                    with open(self.path, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
                except OSError as exc:
                    self._write_error = str(exc)
        return entry
