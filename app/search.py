"""数据包搜索：支持字符串、十六进制字节与正则表达式。"""
from __future__ import annotations

import re
from typing import Callable, List

from .models import PacketRecord

SEARCH_MODES = ("字符串", "十六进制", "正则")

Matcher = Callable[[PacketRecord], bool]


def build_matcher(text: str, mode: str = "字符串") -> Matcher:
    """根据搜索文本与模式构造匹配函数；输入非法时抛出 ValueError。"""
    if not text:
        raise ValueError("搜索内容不能为空")
    normalized = mode.strip().lower()
    if normalized in ("hex", "十六进制"):
        cleaned = "".join(text.split()).replace("0x", "").replace("0X", "")
        if len(cleaned) % 2:
            raise ValueError("十六进制字节数必须为偶数（每字节两位）")
        if not cleaned:
            raise ValueError("十六进制内容不能为空")
        try:
            needle = bytes.fromhex(cleaned)
        except ValueError:
            raise ValueError("十六进制内容包含非法字符") from None

        def match_hex(record: PacketRecord) -> bool:
            return needle in (record.raw or b"")

        return match_hex

    if normalized in ("regex", "正则"):
        try:
            pattern = re.compile(text, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"无效的正则表达式：{exc}") from None

        def match_regex(record: PacketRecord) -> bool:
            if pattern.search(record.info) or pattern.search(record.protocol):
                return True
            if pattern.search(":".join(record.layers)):
                return True
            try:
                return pattern.search((record.raw or b"").decode("latin-1")) is not None
            except Exception:
                return False

        return match_regex

    needle = text.encode("utf-8")
    needle_lower = text.lower()

    def match_text(record: PacketRecord) -> bool:
        raw = record.raw or b""
        if needle in raw:
            return True
        if needle_lower in record.info.lower() or needle_lower in record.protocol.lower():
            return True
        return needle in (":" .join(record.layers)).encode("utf-8")

    return match_text


def search_records(records: List[PacketRecord], text: str, mode: str = "字符串") -> List[int]:
    """返回匹配记录在 records 中的下标列表（便于测试与批量检索）。"""
    matcher = build_matcher(text, mode)
    return [index for index, record in enumerate(records) if matcher(record)]
