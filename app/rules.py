"""抓包触发规则：命中指定显示过滤条件后自动保留前后时间窗口内的数据包。"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Deque, List, Optional

from .display_filter import CompiledFilter
from .models import PacketRecord


@dataclass
class TriggerConfig:
    expression: str
    pre_seconds: float = 2.0
    post_seconds: float = 3.0
    max_triggers: int = 1


@dataclass
class TriggerEvent:
    trigger_number: int
    trigger_ts: float
    trigger_info: str
    records: List[PacketRecord] = field(default_factory=list)


class TriggerWindow:
    """维护前置环形缓冲，命中规则后收集 [t-pre, t+post] 的记录。"""

    def __init__(self, compiled: CompiledFilter, pre_seconds: float = 2.0, post_seconds: float = 3.0, max_triggers: int = 1) -> None:
        if pre_seconds < 0 or post_seconds < 0:
            raise ValueError("pre/post 时间窗口不能为负数")
        if max_triggers < 1:
            raise ValueError("max_triggers 至少为 1")
        self.compiled = compiled
        self.pre_seconds = float(pre_seconds)
        self.post_seconds = float(post_seconds)
        self.max_triggers = int(max_triggers)
        self._buffer: Deque[PacketRecord] = deque()
        self._active: Optional[TriggerEvent] = None
        self._active_deadline = 0.0
        self._completed: List[TriggerEvent] = []
        self._trigger_count = 0

    @property
    def triggered(self) -> bool:
        return self._trigger_count > 0

    @property
    def done(self) -> bool:
        return self._trigger_count >= self.max_triggers and self._active is None

    @property
    def events(self) -> List[TriggerEvent]:
        return list(self._completed)

    def collected_records(self) -> List[PacketRecord]:
        records: List[PacketRecord] = []
        seen: set[int] = set()
        for event in self._completed:
            for record in event.records:
                if id(record) not in seen:
                    seen.add(id(record))
                    records.append(record)
        if self._active is not None:
            for record in self._active.records:
                if id(record) not in seen:
                    seen.add(id(record))
                    records.append(record)
        return records

    def feed(self, record: PacketRecord) -> bool:
        """喂入一条记录；返回 True 表示全部触发窗口已结束，可停止抓包。"""
        ts = record.timestamp
        # 先处理已激活窗口的到期
        if self._active is not None and ts > self._active_deadline:
            self._completed.append(self._active)
            self._active = None
            if self._trigger_count >= self.max_triggers:
                return True

        if self._active is not None:
            self._active.records.append(record)
            return False

        if self._trigger_count < self.max_triggers and self.compiled.matches(record.fields, record.layers):
            self._trigger_count += 1
            collected = [item for item in self._buffer if item.timestamp >= ts - self.pre_seconds]
            collected.append(record)
            self._active = TriggerEvent(
                trigger_number=self._trigger_count,
                trigger_ts=ts,
                trigger_info=f"#{record.number} {record.protocol} {record.info}",
                records=collected,
            )
            self._active_deadline = ts + self.post_seconds
            self._buffer.clear()
            if self.post_seconds <= 0:
                self._completed.append(self._active)
                self._active = None
                return self._trigger_count >= self.max_triggers
            return False

        # 未触发：维护前置环形缓冲
        self._buffer.append(record)
        cutoff = ts - self.pre_seconds
        while self._buffer and self._buffer[0].timestamp < cutoff:
            self._buffer.popleft()
        return False

    def finish(self) -> List[TriggerEvent]:
        """抓包结束时调用：收尾尚未到期的活动窗口。"""
        if self._active is not None:
            self._completed.append(self._active)
            self._active = None
        return list(self._completed)
