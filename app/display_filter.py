"""显示过滤器：Wireshark 风格的字段过滤表达式。

支持：
- 字段比较：== != > >= < <=
- 字符串包含：contains（区分大小写）；正则匹配：~（不区分大小写）
- 逻辑运算：&& / and、|| / or、! / not，括号分组
- 协议名简写：http、dns、tls、tcp、udp、ip、icmp 等
- 字段存在性判断：直接写字段名（如 dns.qname）
- IP 地址与 CIDR：ip.addr == 192.168.1.0/24（任意一侧地址命中即可）
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

__all__ = [
    "FilterSyntaxError",
    "CompiledFilter",
    "compile_filter",
    "register_field_types",
    "FIELD_TYPES",
    "PROTOCOL_ALIASES",
]


def register_field_types(types: Dict[str, str]) -> None:
    """供插件注册自定义显示过滤字段类型（num / str / ip）。"""
    for name, ftype in types.items():
        if ftype in ("num", "str", "ip"):
            FIELD_TYPES[name] = ftype


def register_protocol_alias(alias: str, layer: Optional[str] = None) -> None:
    """供插件注册协议名简写（例如 redis 对应层名 Redis）。"""
    key = alias.strip().lower()
    if key:
        PROTOCOL_ALIASES[key] = (layer or alias,)


class FilterSyntaxError(ValueError):
    """显示过滤器语法错误，position 为出错位置。"""

    def __init__(self, message: str, position: int = -1) -> None:
        super().__init__(message)
        self.position = position


# 字段类型：num 数值 / str 字符串 / ip IP 地址
FIELD_TYPES: Dict[str, str] = {
    "frame.number": "num",
    "frame.len": "num",
    "frame.time": "num",
    "frame.protocols": "str",
    "protocol": "str",
    "expert.severity": "str",
    "expert.message": "str",
    "eth.src": "str",
    "eth.dst": "str",
    "eth.type": "num",
    "vlan.id": "num",
    "ip.version": "num",
    "ip.hdr_len": "num",
    "ip.dsfield": "num",
    "ip.len": "num",
    "ip.id": "num",
    "ip.flags.df": "num",
    "ip.flags.mf": "num",
    "ip.frag_offset": "num",
    "ip.ttl": "num",
    "ip.proto": "num",
    "ip.checksum": "num",
    "ip.checksum.status": "str",
    "ip.src": "ip",
    "ip.dst": "ip",
    "ip.addr": "ip",
    "ipv6.version": "num",
    "ipv6.plen": "num",
    "ipv6.nxt": "num",
    "ipv6.hlim": "num",
    "ipv6.src": "ip",
    "ipv6.dst": "ip",
    "ipv6.addr": "ip",
    "arp.opcode": "num",
    "arp.src.hw_mac": "str",
    "arp.src.proto_ipv4": "ip",
    "arp.dst.hw_mac": "str",
    "arp.dst.proto_ipv4": "ip",
    "tcp.srcport": "num",
    "tcp.dstport": "num",
    "tcp.port": "num",
    "tcp.seq": "num",
    "tcp.ack": "num",
    "tcp.hdr_len": "num",
    "tcp.len": "num",
    "tcp.window": "num",
    "tcp.checksum": "num",
    "tcp.checksum.status": "str",
    "tcp.urgent_pointer": "num",
    "tcp.flags": "num",
    "tcp.flags.fin": "num",
    "tcp.flags.syn": "num",
    "tcp.flags.rst": "num",
    "tcp.flags.psh": "num",
    "tcp.flags.ack": "num",
    "tcp.flags.urg": "num",
    "tcp.flags.ece": "num",
    "tcp.flags.cwr": "num",
    "tcp.flags.ns": "num",
    "tcp.stream": "num",
    "udp.srcport": "num",
    "udp.dstport": "num",
    "udp.port": "num",
    "udp.length": "num",
    "udp.checksum": "num",
    "udp.checksum.status": "str",
    "udp.stream": "num",
    "icmp.type": "num",
    "icmp.code": "num",
    "icmp.checksum": "num",
    "icmpv6.type": "num",
    "icmpv6.code": "num",
    "dns.id": "num",
    "dns.flags.response": "num",
    "dns.flags.opcode": "num",
    "dns.flags.truncated": "num",
    "dns.flags.recdesired": "num",
    "dns.flags.recavail": "num",
    "dns.rcode": "num",
    "dns.count.queries": "num",
    "dns.count.answers": "num",
    "dns.count.authority": "num",
    "dns.count.additional": "num",
    "dns.qname": "str",
    "dns.qtype": "str",
    "dns.answer": "str",
    "http.request": "num",
    "http.response": "num",
    "http.request.method": "str",
    "http.request.uri": "str",
    "http.request.version": "str",
    "http.response.code": "num",
    "http.response.version": "str",
    "http.host": "str",
    "http.user_agent": "str",
    "http.content_type": "str",
    "http.server": "str",
    "tls.record.content_type": "num",
    "tls.record.version": "str",
    "tls.handshake.type": "num",
    "tls.handshake.version": "str",
    "tls.handshake.ciphersuite": "str",
    "tls.handshake.supported_versions": "str",
    "tls.sni": "str",
    "tls.handshake.extensions_server_name": "str",
    "tls.handshake.extensions_alpn_str": "str",
    "tls.ja3": "str",
    "tls.ja3.string": "str",
    "tls.alert.level": "num",
    "tls.alert.description": "num",
    "ssh.protocol": "str",
    "dhcp.option.dhcp": "num",
    "dhcp.id": "str",
    "dhcp.ip.your": "ip",
    "dhcp.hw.mac_addr": "str",
    "dhcp.hostname": "str",
    "ntp.flags.version": "num",
    "ntp.flags.mode": "num",
    "ntp.stratum": "num",
    "mqtt.type": "num",
    "mqtt.type_name": "str",
    "mqtt.topic": "str",
    "mqtt.clientid": "str",
    "mqtt.qos": "num",
    "mqtt.retain": "num",
    "mqtt.dup": "num",
    "mqtt.msg_len": "num",
    "mqtt.return_code": "num",
}


# 协议简写 -> 需要命中的层名称
PROTOCOL_ALIASES: Dict[str, Tuple[str, ...]] = {
    "http": ("HTTP",),
    "dns": ("DNS",),
    "tls": ("TLS",),
    "ssl": ("TLS",),
    "tcp": ("TCP",),
    "udp": ("UDP",),
    "icmp": ("ICMP",),
    "icmpv6": ("ICMPv6",),
    "arp": ("ARP",),
    "ip": ("IPv4", "IPv6"),
    "ipv4": ("IPv4",),
    "ipv6": ("IPv6",),
    "ssh": ("SSH",),
    "dhcp": ("DHCP",),
    "ntp": ("NTP",),
    "mqtt": ("MQTT",),
    "vlan": ("VLAN",),
    "eth": ("Ethernet",),
    "ethernet": ("Ethernet",),
}

_PREDICATE = Callable[[Dict[str, Any], List[str]], bool]


class CompiledFilter:
    """编译后的显示过滤器，可对每条数据包记录求值。"""

    def __init__(self, source: str, predicate: _PREDICATE) -> None:
        self.source = source
        self._predicate = predicate

    def matches(self, fields: Dict[str, Any], layers: Optional[List[str]] = None) -> bool:
        try:
            return bool(self._predicate(fields, layers or []))
        except Exception:
            return False

    def __repr__(self) -> str:  # pragma: no cover - 调试辅助
        return f"CompiledFilter({self.source!r})"


def _tokenize(text: str) -> List[Tuple[str, str, int]]:
    tokens: List[Tuple[str, str, int]] = []
    i = 0
    n = len(text)
    multi_ops = ("&&", "||", "==", "!=", ">=", "<=")
    single_ops = "~!()><"
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            start = i
            i += 1
            buf: List[str] = []
            while i < n and text[i] != quote:
                if text[i] == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                else:
                    buf.append(text[i])
                    i += 1
            if i >= n:
                raise FilterSyntaxError("字符串未闭合", start)
            i += 1
            tokens.append(("str", "".join(buf), start))
            continue
        matched = False
        for op in multi_ops:
            if text.startswith(op, i):
                tokens.append(("op", op, i))
                i += len(op)
                matched = True
                break
        if matched:
            continue
        if ch in single_ops:
            tokens.append(("op", ch, i))
            i += 1
            continue
        start = i
        while i < n and not text[i].isspace() and text[i] not in "()!<>=~&|\"'":
            i += 1
        if i == start:
            raise FilterSyntaxError(f"无法识别的字符 '{ch}'", i)
        tokens.append(("word", text[start:i], start))
    tokens.append(("eof", "", n))
    return tokens


def _as_values(raw: Any) -> List[Any]:
    if raw is None:
        return []
    if isinstance(raw, (list, tuple, set, frozenset)):
        return [v for v in raw if v is not None]
    return [raw]


def _compile_field_value(field: str, ftype: str, op: str, value: Any, pos: int) -> _PREDICATE:
    is_positive_equality = op in ("==", "contains", "~")

    if ftype == "num":
        if isinstance(value, bool):
            num = int(value)
        else:
            try:
                if isinstance(value, str):
                    num = int(value, 0) if value.lower().startswith("0x") else float(value) if "." in value else int(value)
                else:
                    num = value
            except (TypeError, ValueError):
                raise FilterSyntaxError(f"字段 '{field}' 需要数值，得到 '{value}'", pos) from None
        if op in ("~", "contains"):
            raise FilterSyntaxError(f"数值字段 '{field}' 不支持 {op} 运算", pos)

        def match_num(fields: Dict[str, Any], layers: List[str]) -> bool:
            raw = fields.get(field)
            if raw is None:
                return False
            vals = _as_values(raw)
            if not vals:
                return False
            for item in vals:
                try:
                    current = float(item) if isinstance(num, float) else int(item)
                except (TypeError, ValueError):
                    continue
                if op == "==" and current == num:
                    return True
                if op == "!=" and current != num:
                    return True
                if op == ">" and current > num:
                    return True
                if op == ">=" and current >= num:
                    return True
                if op == "<" and current < num:
                    return True
                if op == "<=" and current <= num:
                    return True
            return False

        if op == "!=":
            def neg_match_num(fields: Dict[str, Any], layers: List[str]) -> bool:
                raw = fields.get(field)
                if raw is None:
                    return False
                vals = _as_values(raw)
                if not vals:
                    return False
                for item in vals:
                    try:
                        current = float(item) if isinstance(num, float) else int(item)
                    except (TypeError, ValueError):
                        continue
                    if current == num:
                        return False
                return True

            return neg_match_num
        return match_num

    if ftype == "ip":
        text = str(value)
        try:
            if "/" in text:
                network = ipaddress.ip_network(text, strict=False)
                addr = None
            else:
                addr = ipaddress.ip_address(text)
                network = None
        except ValueError:
            raise FilterSyntaxError(f"无效的 IP 地址或网段 '{text}'", pos) from None
        if op not in ("==", "!="):
            raise FilterSyntaxError(f"IP 字段 '{field}' 不支持 {op} 运算", pos)

        def ip_matches(item: Any) -> bool:
            try:
                parsed = ipaddress.ip_address(str(item))
            except ValueError:
                return False
            if network is not None:
                return parsed.version == network.version and parsed in network
            return parsed == addr

        def match_ip(fields: Dict[str, Any], layers: List[str]) -> bool:
            raw = fields.get(field)
            if raw is None:
                return False
            vals = _as_values(raw)
            if not vals:
                return False
            if op == "!=":
                return all(not ip_matches(v) for v in vals)
            return any(ip_matches(v) for v in vals)

        return match_ip

    # 字符串字段
    if op in (">", ">=", "<", "<="):
        target = str(value)

        def cmp_str(fields: Dict[str, Any], layers: List[str]) -> bool:
            raw = fields.get(field)
            for item in _as_values(raw):
                current = str(item)
                if op == ">" and current > target:
                    return True
                if op == ">=" and current >= target:
                    return True
                if op == "<" and current < target:
                    return True
                if op == "<=" and current <= target:
                    return True
            return False

        return cmp_str

    if op == "~":
        try:
            pattern = re.compile(str(value), re.IGNORECASE)
        except re.error as exc:
            raise FilterSyntaxError(f"无效的正则表达式：{exc}", pos) from None

        def regex_str(fields: Dict[str, Any], layers: List[str]) -> bool:
            for item in _as_values(fields.get(field)):
                if pattern.search(str(item)):
                    return True
            return False

        return regex_str

    target = str(value)
    ci = field == "protocol"

    def text_vals(fields: Dict[str, Any]) -> List[str]:
        return [str(v).lower() if ci else str(v) for v in _as_values(fields.get(field))]

    if op == "contains":
        needle = target.lower() if ci else target

        def contains_str(fields: Dict[str, Any], layers: List[str]) -> bool:
            return any(needle in item for item in text_vals(fields))

        return contains_str
    if op == "!=":
        want = target.lower() if ci else target

        def neq_str(fields: Dict[str, Any], layers: List[str]) -> bool:
            raw = fields.get(field)
            if raw is None:
                return False
            vals = text_vals(fields)
            if not vals:
                return False
            return all(item != want for item in vals)

        return neq_str
    if op == "==":
        want = target.lower() if ci else target

        def eq_str(fields: Dict[str, Any], layers: List[str]) -> bool:
            return any(item == want for item in text_vals(fields))

        return eq_str
    raise FilterSyntaxError(f"不支持的运算符 '{op}'", pos)


class _Parser:
    def __init__(self, tokens: List[Tuple[str, str, int]], source: str) -> None:
        self.tokens = tokens
        self.index = 0
        self.source = source

    def peek(self) -> Tuple[str, str, int]:
        return self.tokens[self.index]

    def advance(self) -> Tuple[str, str, int]:
        tok = self.tokens[self.index]
        self.index += 1
        return tok

    def _is_keyword(self, token: Tuple[str, str, int], *words: str) -> bool:
        return token[0] == "word" and token[1].lower() in words

    def _is_op(self, token: Tuple[str, str, int], *ops: str) -> bool:
        return token[0] == "op" and token[1] in ops

    def parse(self) -> CompiledFilter:
        if self.peek()[0] == "eof":
            raise FilterSyntaxError("过滤表达式为空", 0)
        predicate = self.parse_or()
        tok = self.peek()
        if tok[0] != "eof":
            raise FilterSyntaxError(f"多余的内容 '{tok[1]}'", tok[2])
        return CompiledFilter(self.source, predicate)

    def parse_or(self) -> _PREDICATE:
        left = self.parse_and()
        while True:
            tok = self.peek()
            if self._is_op(tok, "||") or self._is_keyword(tok, "or"):
                self.advance()
                right = self.parse_and()
                l, r = left, right
                left = lambda fields, layers, l=l, r=r: l(fields, layers) or r(fields, layers)
            else:
                return left

    def parse_and(self) -> _PREDICATE:
        left = self.parse_not()
        while True:
            tok = self.peek()
            if self._is_op(tok, "&&") or self._is_keyword(tok, "and"):
                self.advance()
                right = self.parse_not()
                l, r = left, right
                left = lambda fields, layers, l=l, r=r: l(fields, layers) and r(fields, layers)
            else:
                return left

    def parse_not(self) -> _PREDICATE:
        tok = self.peek()
        if self._is_op(tok, "!") or self._is_keyword(tok, "not"):
            self.advance()
            operand = self.parse_not()
            return lambda fields, layers, o=operand: not o(fields, layers)
        return self.parse_primary()

    def parse_primary(self) -> _PREDICATE:
        tok = self.peek()
        if self._is_op(tok, "("):
            self.advance()
            inner = self.parse_or()
            closing = self.peek()
            if not self._is_op(closing, ")"):
                raise FilterSyntaxError("缺少右括号 ')'", closing[2])
            self.advance()
            return inner
        if tok[0] not in ("word",):
            raise FilterSyntaxError(f"此处需要字段名，得到 '{tok[1]}'", tok[2])
        name_tok = self.advance()
        name = name_tok[1]

        # 判断后面是否跟比较运算符
        nxt = self.peek()
        op: Optional[str] = None
        if nxt[0] == "op" and nxt[1] in ("==", "!=", ">", ">=", "<", "<=", "~"):
            op = nxt[1]
            self.advance()
        elif nxt[0] == "word" and nxt[1].lower() == "contains":
            op = "contains"
            self.advance()
        elif nxt[0] == "word" and nxt[1].lower() == "matches":
            op = "~"
            self.advance()

        if op is None:
            # 裸字段：协议名简写或字段存在性判断（数值 0 视为未出现）
            if name in FIELD_TYPES:
                return lambda fields, layers, f=name: any(bool(v) for v in _as_values(fields.get(f)))
            alias = PROTOCOL_ALIASES.get(name.lower())
            if alias is None:
                raise FilterSyntaxError(f"未知字段或协议 '{name}'", name_tok[2])
            wanted = tuple(layer.lower() for layer in alias)
            return lambda fields, layers, w=wanted: any(str(layer).lower() in w for layer in layers) or str(
                fields.get("protocol", "")
            ).lower() in w

        value_tok = self.peek()
        if value_tok[0] not in ("word", "str"):
            raise FilterSyntaxError(f"运算符 '{op}' 后缺少值", value_tok[2])
        self.advance()
        value: Any = value_tok[1]

        ftype = FIELD_TYPES.get(name)
        if ftype is None:
            raise FilterSyntaxError(f"未知字段 '{name}'", name_tok[2])
        return _compile_field_value(name, ftype, op, value, value_tok[2])


def compile_filter(expression: str) -> CompiledFilter:
    """编译显示过滤器表达式；语法错误时抛出 FilterSyntaxError。"""
    source = (expression or "").strip()
    tokens = _tokenize(source)
    return _Parser(tokens, source).parse()
