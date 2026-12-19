"""环形文件轮转写入：按大小自动切分 pcapng 并限制保留文件数量。"""
from __future__ import annotations

import os
import threading
from typing import List, Optional

from .pcap_io import PcapWriter

__all__ = ["RingFileWriter"]


class RingFileWriter:
    """线程安全的环形抓包文件写入器。

    - 当前文件大小达到 max_size_bytes 时自动关闭并创建下一个文件；
    - 文件数量超过 max_files 时删除最旧的环形文件；
    - 所有文件使用同一个序号前缀（prefix_00001.pcapng ...）。
    """

    def __init__(
        self,
        directory: str,
        prefix: str = "capture",
        max_size_bytes: int = 64 * 1024 * 1024,
        max_files: int = 8,
        snaplen: int = 262144,
    ) -> None:
        if max_files < 1:
            raise ValueError("max_files 至少为 1")
        if max_size_bytes < 256:
            max_size_bytes = 256
        self.directory = directory
        self.prefix = prefix
        self.max_size_bytes = int(max_size_bytes)
        self.max_files = int(max_files)
        self.snaplen = snaplen
        self._lock = threading.RLock()
        self._index = 0
        self._writer: Optional[PcapWriter] = None
        self._current_path = ""
        self._current_bytes = 0
        self.files: List[str] = []
        self.total_packets = 0
        os.makedirs(self.directory, exist_ok=True)

    @property
    def current_path(self) -> str:
        return self._current_path

    def _rotate(self) -> None:
        if self._writer is not None:
            try:
                self._writer.close()
            finally:
                self._writer = None
        while len(self.files) >= self.max_files:
            oldest = self.files.pop(0)
            try:
                if os.path.exists(oldest):
                    os.remove(oldest)
            except OSError:
                pass
        self._index += 1
        path = os.path.join(self.directory, f"{self.prefix}_{self._index:05d}.pcapng")
        self._writer = PcapWriter(path, pcapng=True, snaplen=self.snaplen)
        self._writer._open()
        self._current_path = path
        self._current_bytes = 0
        self.files.append(path)

    def write(self, timestamp: float, data: bytes, linktype: int = 1, orig_len: Optional[int] = None) -> None:
        with self._lock:
            if self._writer is None or (
                self._current_bytes > 0 and self._current_bytes + len(data) > self.max_size_bytes
            ):
                self._rotate()
            assert self._writer is not None
            self._writer.write(timestamp, data, linktype, orig_len)
            self._current_bytes += len(data) + 64
            self.total_packets += 1

    def close(self) -> None:
        with self._lock:
            if self._writer is not None:
                try:
                    self._writer.close()
                finally:
                    self._writer = None

    def __enter__(self) -> "RingFileWriter":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
