"""可配置的数据包着色规则引擎。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from .display_filter import CompiledFilter, FilterSyntaxError, compile_filter


@dataclass
class ColoringRule:
    """单条着色规则：按显示过滤表达式匹配，取第一条命中的前景/背景色。"""

    name: str
    expression: str
    foreground: str = ""
    background: str = ""
    enabled: bool = True
    _compiled: Optional[CompiledFilter] = field(default=None, repr=False, compare=False)
    error: str = field(default="", repr=False, compare=False)

    def prepare(self) -> None:
        self._compiled = None
        self.error = ""
        if not self.enabled or not self.expression.strip():
            return
        try:
            self._compiled = compile_filter(self.expression)
        except FilterSyntaxError as exc:
            self.error = str(exc)

    def matches(self, fields: dict, layers: List[str]) -> bool:
        if self._compiled is None and self.enabled and self.expression.strip() and not self.error:
            self.prepare()
        return self._compiled is not None and self._compiled.matches(fields, layers)


DEFAULT_RULES = [
    ColoringRule("错误专家信息", "expert.severity == Error", "#b71c1c", "#fdecea"),
    ColoringRule("警告专家信息", "expert.severity == Warning", "#7a4f00", "#fff4d6"),
    ColoringRule("HTTP", "http", "#1b6e3a", ""),
    ColoringRule("DNS", "dns", "#1657a8", ""),
    ColoringRule("TLS", "tls", "#6a2c91", ""),
    ColoringRule("ARP/ICMP", "arp || icmp || icmpv6", "#a85d00", ""),
    ColoringRule("SSH", "ssh", "#00695c", ""),
]


def default_rules() -> List[ColoringRule]:
    return [
        ColoringRule(rule.name, rule.expression, rule.foreground, rule.background, rule.enabled)
        for rule in DEFAULT_RULES
    ]


class ColoringEngine:
    """按顺序求值着色规则。"""

    def __init__(self, rules: Optional[List[ColoringRule]] = None) -> None:
        self.rules: List[ColoringRule] = list(rules) if rules is not None else default_rules()
        self.prepare()

    def prepare(self) -> None:
        for rule in self.rules:
            rule.prepare()

    def invalid_rules(self) -> List[ColoringRule]:
        return [rule for rule in self.rules if rule.error]

    def color_for(self, fields: dict, layers: List[str]) -> Tuple[Optional[str], Optional[str]]:
        for rule in self.rules:
            if rule.matches(fields, layers):
                return (rule.foreground or None, rule.background or None)
        return (None, None)

    def export_rules(self) -> List[ColoringRule]:
        return [
            ColoringRule(rule.name, rule.expression, rule.foreground, rule.background, rule.enabled)
            for rule in self.rules
        ]
