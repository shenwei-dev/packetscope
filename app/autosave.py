"""会话自动保存与崩溃恢复快照。"""
from __future__ import annotations

import os
import threading
from typing import Iterable, Optional

from .models import PacketRecord
from .pcap_io import PcapWriter

__all__ = ["default_state_dir", "SessionAutosave"]


def default_state_dir() -> str:
    env = os.environ.get("PACKETSCOPE_STATE_DIR")
    if env:
        return env
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    else:
        base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "PacketScope")


class SessionAutosave:
    """管理单份自动保存快照（pcapng），用于异常退出后的恢复。"""

    def __init__(self, directory: Optional[str] = None, filename: str = "autosave.pcapng") -> None:
        self.directory = directory or default_state_dir()
        self.path = os.path.join(self.directory, filename)
        self._lock = threading.Lock()
        self.last_error = ""

    def exists(self) -> bool:
        try:
            return os.path.isfile(self.path) and os.path.getsize(self.path) > 0
        except OSError:
            return False

    def size(self) -> int:
        try:
            return os.path.getsize(self.path)
        except OSError:
            return 0

    def snapshot(self, records: Iterable[PacketRecord]) -> bool:
        """原子写入当前会话快照；没有记录时返回 False。"""
        record_list = list(records)
        if not record_list:
            return False
        with self._lock:
            try:
                os.makedirs(self.directory, exist_ok=True)
                temp_path = self.path + ".tmp"
                with PcapWriter(temp_path, pcapng=True, snaplen=262144) as writer:
                    for record in record_list:
                        writer.write(record.timestamp, record.raw, record.linktype, record.length)
                os.replace(temp_path, self.path)
                self.last_error = ""
                return True
            except Exception as exc:
                self.last_error = str(exc)
                try:
                    temp_path = self.path + ".tmp"
                    if os.path.exists(temp_path):
                        os.remove(temp_path)
                except OSError:
                    pass
                return False

    def clear(self) -> None:
        with self._lock:
            try:
                if os.path.exists(self.path):
                    os.remove(self.path)
            except OSError as exc:
                self.last_error = str(exc)
