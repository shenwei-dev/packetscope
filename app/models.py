"""数据包展示模型。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


def format_hexdump(data: bytes, width: int = 16) -> str:
    """生成带偏移与 ASCII 视图的十六进制转储。"""
    if not data:
        return "(空数据包)"
    lines: List[str] = []
    for offset in range(0, len(data), width):
        chunk = data[offset:offset + width]
        hex_part = " ".join(f"{byte:02X}" for byte in chunk)
        ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append(f"{offset:08X}  {hex_part:<{width * 3 - 1}}  {ascii_part}")
    return "\n".join(lines)


@dataclass(slots=True)
class ExpertInfo:
    """专家信息：对异常或值得关注的数据包给出分级提示。"""

    severity: str  # Error / Warning / Note
    message: str


@dataclass(slots=True)
class FieldNode:
    """协议树节点，offset/length 为该字段在原始帧中的字节范围。"""

    name: str
    value: str = ""
    offset: int = -1
    length: int = 0
    children: List["FieldNode"] = field(default_factory=list)


@dataclass(slots=True)
class PacketRecord:
    """一条用于 GUI 展示与分析的完整数据包记录（原始字节只保留一份）。"""

    number: int
    timestamp: float
    source: str
    destination: str
    protocol: str
    length: int
    info: str
    layers: List[str] = field(default_factory=list)
    raw: bytes = b""
    fields: Dict[str, Any] = field(default_factory=dict)
    tree: List[FieldNode] = field(default_factory=list)
    expert: List[ExpertInfo] = field(default_factory=list)
    linktype: int = 1

    @property
    def hexdump(self) -> str:
        """按需生成十六进制视图，避免抓包时对每个包预生成字符串。"""
        return format_hexdump(self.raw)
