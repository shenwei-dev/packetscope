"""会话跟踪、TCP 流重组与 Follow Stream。"""
from __future__ import annotations

import gzip
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .dissect import ParsedPacket
from .models import ExpertInfo, format_hexdump

Endpoint = Tuple[str, int]

_NON_APP_PROTOCOLS = {"TCP", "UDP", "IPv4", "IPv6", "Ethernet", "OTHER", "Raw"}


@dataclass(slots=True)
class Flow:
    """一条双向会话（TCP 流或 UDP 会话）。"""

    proto: str
    stream_id: int
    client: Endpoint
    server: Endpoint
    key: tuple
    first_ts: float = 0.0
    last_ts: float = 0.0
    packets: int = 0
    bytes: int = 0
    packets_c2s: int = 0
    packets_s2c: int = 0
    bytes_c2s: int = 0
    bytes_s2c: int = 0
    retransmissions: int = 0
    out_of_order: int = 0
    app_protocol: str = ""
    # 每方向：(ts, 相对序号, payload) 或 UDP 的 (ts, 0, payload)
    segments: Tuple[List[Tuple[float, int, bytes]], List[Tuple[float, int, bytes]]] = field(
        default_factory=lambda: ([], [])
    )
    seq_base: List[Optional[int]] = field(default_factory=lambda: [None, None])
    max_end: List[int] = field(default_factory=lambda: [0, 0])
    zero_window: List[bool] = field(default_factory=lambda: [False, False])
    # 每方向已接收字节区间（用于准确区分重传与乱序补洞）
    intervals: Tuple[List[Tuple[int, int]], List[Tuple[int, int]]] = field(
        default_factory=lambda: ([], [])
    )

    @property
    def client_label(self) -> str:
        return f"{self.client[0]}:{self.client[1]}"

    @property
    def server_label(self) -> str:
        return f"{self.server[0]}:{self.server[1]}"

    @property
    def duration(self) -> float:
        return max(self.last_ts - self.first_ts, 0.0)

    def reassemble(self, direction: int) -> bytes:
        """按 TCP 序号重组某个方向的字节流；UDP 直接拼接负载。"""
        segments = self.segments[direction]
        if not segments:
            return b""
        if self.proto != "TCP":
            out = bytearray()
            for _ts, _rel, payload in segments:
                out.extend(payload)
            return bytes(out)
        out = bytearray()
        for rel, payload in sorted(((rel, payload) for _ts, rel, payload in segments), key=lambda item: item[0]):
            current = len(out)
            if rel >= current:
                # 正常顺序，或存在始终未捕获的缺口：直接拼接已有数据
                out.extend(payload)
            elif rel + len(payload) > current:
                out.extend(payload[current - rel:])
        return bytes(out)

    def conversations_row(self) -> Dict[str, Any]:
        duration = self.duration
        total_seconds = duration if duration > 0.001 else 0.001
        return {
            "stream": self.stream_id,
            "proto": self.app_protocol or self.proto,
            "transport": self.proto,
            "client": self.client_label,
            "server": self.server_label,
            "packets": self.packets,
            "bytes": self.bytes,
            "duration": duration,
            "bps": self.bytes * 8.0 / total_seconds,
            "retrans": self.retransmissions,
            "out_of_order": self.out_of_order,
            "key": self.key,
        }

    def reset_data(self) -> None:
        """把已有会话转为只读统计基线（用于后台批量加载场景之外的重置）。"""
        self.segments = ([], [])
        self.seq_base = [None, None]
        self.max_end = [0, 0]
        self.zero_window = [False, False]
        self.intervals = ([], [])


class FlowTracker:
    """维护当前会话的全部 Flow，并在解析时追加流号与专家信息。"""

    def __init__(self) -> None:
        self.flows: Dict[tuple, Flow] = {}
        self._stream_ids = {"TCP": 0, "UDP": 0}

    def clear(self) -> None:
        self.flows.clear()
        self._stream_ids = {"TCP": 0, "UDP": 0}

    # ------------------------------------------------------------------
    def process(self, parsed: ParsedPacket, frame_no: int, timestamp: float, frame_len: int) -> Optional[Flow]:
        if "tcp.srcport" in parsed.fields and "tcp.seq" in parsed.fields:
            proto = "TCP"
            sport = int(parsed.fields["tcp.srcport"])
            dport = int(parsed.fields["tcp.dstport"])
        elif "udp.srcport" in parsed.fields:
            proto = "UDP"
            sport = int(parsed.fields["udp.srcport"])
            dport = int(parsed.fields["udp.dstport"])
        else:
            return None

        sender: Endpoint = (parsed.source, sport)
        receiver: Endpoint = (parsed.destination, dport)
        key = (proto, sender, receiver) if sender <= receiver else (proto, receiver, sender)
        flow = self.flows.get(key)
        if flow is None:
            stream_id = self._stream_ids[proto]
            self._stream_ids[proto] = stream_id + 1
            flow = Flow(
                proto=proto,
                stream_id=stream_id,
                client=sender,
                server=receiver,
                key=key,
                first_ts=timestamp,
                last_ts=timestamp,
            )
            self.flows[key] = flow
        flow.packets += 1
        flow.bytes += frame_len
        if flow.first_ts == 0.0 or timestamp < flow.first_ts:
            flow.first_ts = timestamp
        if timestamp > flow.last_ts:
            flow.last_ts = timestamp

        direction = 0 if sender == flow.client else 1
        if direction == 0:
            flow.packets_c2s += 1
            flow.bytes_c2s += frame_len
        else:
            flow.packets_s2c += 1
            flow.bytes_s2c += frame_len

        app = parsed.protocol
        if app and app not in _NON_APP_PROTOCOLS and not flow.app_protocol:
            flow.app_protocol = app

        parsed.fields["tcp.stream" if proto == "TCP" else "udp.stream"] = flow.stream_id
        payload = parsed.payload if parsed.payload else b""
        if proto == "TCP":
            self._process_tcp(flow, parsed, direction, payload, timestamp, frame_no)
        elif payload:
            flow.segments[direction].append((timestamp, 0, payload))
        return flow

    def _process_tcp(
        self,
        flow: Flow,
        parsed: ParsedPacket,
        direction: int,
        payload: bytes,
        timestamp: float,
        frame_no: int,
    ) -> None:
        fields = parsed.fields
        seq = int(fields.get("tcp.seq", 0))
        syn = bool(fields.get("tcp.flags.syn", 0))
        rst = bool(fields.get("tcp.flags.rst", 0))
        window = int(fields.get("tcp.window", 0))

        if window == 0 and not syn and not rst and not flow.zero_window[direction]:
            flow.zero_window[direction] = True
            parsed.expert.append(ExpertInfo("Note", f"TCP Zero Window（流 {flow.stream_id}）"))
        if rst:
            parsed.expert.append(ExpertInfo("Note", f"TCP RST：连接被重置（流 {flow.stream_id}）"))
        if not payload:
            return

        if flow.seq_base[direction] is None:
            # SYN 占用一个序号，因此数据从 seq+1 开始计为偏移 0
            flow.seq_base[direction] = (seq + (1 if syn else 0)) & 0xFFFFFFFF
        base = flow.seq_base[direction]
        rel = (seq + (1 if syn else 0) - base) & 0xFFFFFFFF
        end = rel + len(payload)
        max_end = flow.max_end[direction]

        if max_end > 0 and len(payload) > 1 and rel <= 256 * 1024 * 1024:
            overlap = _overlap_len(flow.intervals[direction], rel, end)
            if overlap > 0:
                flow.retransmissions += 1
                if overlap >= len(payload):
                    parsed.expert.append(
                        ExpertInfo("Warning", f"TCP Retransmission（流 {flow.stream_id}，序号 {seq}）")
                    )
                else:
                    parsed.expert.append(
                        ExpertInfo("Note", f"TCP Retransmission（部分重叠，流 {flow.stream_id}）")
                    )
            elif rel > max_end:
                flow.out_of_order += 1
                parsed.expert.append(
                    ExpertInfo("Note", f"TCP Out-of-Order（流 {flow.stream_id}，序号 {seq}）")
                )
            elif rel < max_end:
                flow.out_of_order += 1
                parsed.expert.append(
                    ExpertInfo("Note", f"TCP Out-of-Order（填补缺口，流 {flow.stream_id}）")
                )
        if end > max_end:
            flow.max_end[direction] = end
        # 防止超大/异常偏移的段占用内存
        if rel <= 256 * 1024 * 1024:
            flow.segments[direction].append((timestamp, rel, payload))
            _add_interval(flow.intervals[direction], rel, end)

        _ = frame_no

    # ------------------------------------------------------------------
    def conversation_rows(self) -> List[Dict[str, Any]]:
        rows = [flow.conversations_row() for flow in self.flows.values()]
        rows.sort(key=lambda row: (-row["packets"], row["stream"]))
        return rows

    def flow_by_key(self, key: tuple) -> Optional[Flow]:
        return self.flows.get(key)

    def find_flow_for_packet(self, fields: Dict[str, Any], source: str, destination: str) -> Optional[Flow]:
        """按记录字段找到对应 Flow（用于 UI 从选中数据包跳转 Follow Stream）。"""
        for proto, sport_key, dport_key in (("TCP", "tcp.srcport", "tcp.dstport"), ("UDP", "udp.srcport", "udp.dstport")):
            if sport_key in fields and dport_key in fields:
                sport = int(fields[sport_key])
                dport = int(fields[dport_key])
                sender = (source, sport)
                receiver = (destination, dport)
                key = (proto, sender, receiver) if sender <= receiver else (proto, receiver, sender)
                return self.flows.get(key)
        return None


def _overlap_len(intervals: List[Tuple[int, int]], start: int, end: int) -> int:
    total = 0
    for left, right in intervals:
        lo = max(left, start)
        hi = min(right, end)
        if hi > lo:
            total += hi - lo
    return total


def _add_interval(intervals: List[Tuple[int, int]], start: int, end: int) -> None:
    intervals.append((start, end))
    intervals.sort()
    merged: List[Tuple[int, int]] = []
    for left, right in intervals:
        if merged and left <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], right))
        else:
            merged.append((left, right))
    intervals[:] = merged


# ----------------------------------------------------------------------
# HTTP 流解码
# ----------------------------------------------------------------------
@dataclass(slots=True)
class HttpMessage:
    start_line: str
    headers: List[Tuple[str, str]]
    body: bytes
    complete: bool = True

    def header(self, name: str) -> Optional[str]:
        lname = name.lower()
        for key, value in self.headers:
            if key.lower() == lname:
                return value
        return None


def _decode_chunked(data: bytes) -> Tuple[bytes, int, bool]:
    """返回 (解码后的正文, 消耗字节数, 是否完整)。"""
    out = bytearray()
    pos = 0
    total = len(data)
    while pos < total:
        line_end = data.find(b"\r\n", pos)
        if line_end == -1:
            return bytes(out), pos, False
        size_text = data[pos:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            return bytes(out), pos, False
        pos = line_end + 2
        if size == 0:
            # 跳过 trailer 直到空行
            trailer_end = data.find(b"\r\n\r\n", pos - 2)
            if trailer_end == -1:
                if data[pos:pos + 2] == b"\r\n":
                    return bytes(out), pos + 2, True
                return bytes(out), total, True
            return bytes(out), trailer_end + 4, True
        if pos + size > total:
            return bytes(out), total, False
        out.extend(data[pos:pos + size])
        pos += size
        if data[pos:pos + 2] == b"\r\n":
            pos += 2
    return bytes(out), pos, False


def parse_http_messages(data: bytes, is_request_hint: bool = False) -> List[HttpMessage]:
    """从重组后的字节流中解析一个或多个 HTTP 消息（best-effort）。"""
    messages: List[HttpMessage] = []
    pos = 0
    total = len(data)
    while pos < total and len(messages) < 256:
        head_end = data.find(b"\r\n\r\n", pos)
        if head_end == -1:
            break
        head_text = data[pos:head_end].decode("latin-1", "replace")
        lines = head_text.split("\r\n")
        if not lines or not lines[0].strip():
            break
        start_line = lines[0].strip()
        headers: List[Tuple[str, str]] = []
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers.append((name.strip(), value.strip()))
        header_map = {k.lower(): v for k, v in headers}
        body_start = head_end + 4
        status_code = 0
        parts = start_line.split(" ", 2)
        is_response = start_line.startswith("HTTP/") and len(parts) >= 2 and parts[1].isdigit()
        if is_response:
            status_code = int(parts[1])
        is_request = not is_response and len(parts) == 3 and parts[2].startswith("HTTP/")
        if not is_response and not is_request:
            break

        body = b""
        complete = True
        next_pos = body_start
        if is_request or (is_response and not (100 <= status_code < 200 or status_code in (204, 304))):
            transfer = header_map.get("transfer-encoding", "").lower()
            if "chunked" in transfer:
                body, consumed, complete = _decode_chunked(data[body_start:])
                next_pos = body_start + consumed
            elif "content-length" in header_map:
                try:
                    length = max(0, int(header_map["content-length"]))
                except ValueError:
                    length = 0
                body = data[body_start:body_start + length]
                complete = len(body) == length
                next_pos = body_start + len(body)
            elif is_response:
                body = data[body_start:]
                next_pos = total
        else:
            next_pos = body_start

        messages.append(HttpMessage(start_line, headers, body, complete))
        if next_pos <= pos:
            break
        pos = next_pos
    return messages


def decode_http_body(body: bytes, content_encoding: str) -> bytes:
    encoding = (content_encoding or "").lower()
    try:
        if "gzip" in encoding:
            return gzip.decompress(body)
        if "deflate" in encoding:
            try:
                return zlib.decompress(body)
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS)
    except Exception:
        return body
    return body


def format_http_message(msg: HttpMessage) -> str:
    lines = [msg.start_line]
    for name, value in msg.headers:
        lines.append(f"{name}: {value}")
    text = "\r\n".join(lines) + "\r\n\r\n"
    if msg.body:
        encoding = msg.header("content-encoding") or ""
        body = decode_http_body(msg.body, encoding)
        sample = body[:4096]
        try:
            decoded = sample.decode("utf-8")
            printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t") / max(len(decoded), 1)
            if printable > 0.85:
                text += decoded + (f"\n... ({len(body) - len(sample)} more bytes)" if len(body) > len(sample) else "")
            else:
                text += f"<二进制正文 {len(body)} 字节>\n" + format_hexdump(body[:128])
        except UnicodeDecodeError:
            text += f"<二进制正文 {len(body)} 字节>\n" + format_hexdump(body[:128])
    if not msg.complete:
        text += "\r\n[消息不完整]"
    return text


def _render_ascii(data: bytes) -> str:
    if not data:
        return ""
    chars = []
    for byte in data:
        if byte in (10, 13, 9):
            chars.append(chr(byte))
        elif 32 <= byte < 127:
            chars.append(chr(byte))
        else:
            chars.append(".")
    return "".join(chars)


@dataclass(slots=True)
class FollowResult:
    """Follow Stream 结果：事件列表与附加说明（如 TLS 解密状态）。"""

    events: List[Tuple[str, str]] = field(default_factory=list)
    note: str = ""


def _looks_tls(data: bytes) -> bool:
    return len(data) >= 5 and data[0] in (20, 21, 22, 23, 24) and data[1] == 3 and data[2] <= 4


def _plaintext_events(flow: Flow, client_data: bytes, server_data: bytes, mode: str) -> List[Tuple[str, str]]:
    events: List[Tuple[str, str]] = []
    if mode == "hex":
        if client_data:
            events.append(("C", format_hexdump(client_data[:4096])))
        if server_data:
            events.append(("S", format_hexdump(server_data[:4096])))
        return events
    client_is_http = client_data[:8] in (
        b"GET ", b"POST ", b"PUT ", b"DELE", b"HEAD", b"OPTI", b"PATC", b"TRAC", b"CONN",
    ) or server_data.startswith(b"HTTP/")
    if client_is_http:
        c_msgs = parse_http_messages(client_data, True) if client_data else []
        s_msgs = parse_http_messages(server_data, False) if server_data else []
        for msg in c_msgs:
            events.append(("C", format_http_message(msg)))
        for msg in s_msgs:
            events.append(("S", format_http_message(msg)))
        if events:
            return events
    if client_data:
        events.append(("C", _render_ascii(client_data)))
    if server_data:
        events.append(("S", _render_ascii(server_data)))
    return events


def follow_stream(flow: Flow, mode: str = "ascii", keylog: Any = None) -> FollowResult:
    """生成 Follow Stream 结果；配置密钥日志时支持 TLS 流解密展示。"""
    client_bytes = flow.reassemble(0)
    server_bytes = flow.reassemble(1)

    if flow.proto == "TCP" and (flow.app_protocol == "TLS" or _looks_tls(client_bytes) or _looks_tls(server_bytes)):
        if keylog is None:
            return FollowResult([], "TLS 加密流量，未配置密钥日志；可加载 SSLKEYLOGFILE 后解密查看")
        from .tls_decrypt import KeyLog, decrypt_tls_flow, load_keylog

        try:
            kl = load_keylog(keylog) if isinstance(keylog, str) else keylog
            if not isinstance(kl, KeyLog):
                return FollowResult([], "密钥日志对象无效")
            result = decrypt_tls_flow(flow, kl)
        except Exception as exc:
            return FollowResult([], f"TLS 解密失败：{exc}")
        if not result.success:
            return FollowResult([], result.reason or "TLS 解密失败")
        note = f"TLS {result.version} 已使用密钥日志解密（{result.records_decrypted} 条记录"
        if result.records_failed:
            note += f"，{result.records_failed} 条失败"
        note += "）"
        events = _plaintext_events(flow, result.client_plaintext, result.server_plaintext, mode)
        if not events:
            note += "；无应用层明文"
        return FollowResult(events, note)

    events: List[Tuple[str, str]] = []
    if flow.proto == "TCP" and mode != "hex":
        client_is_http = flow.app_protocol == "HTTP" or client_bytes[:8] in (
            b"GET ", b"POST ", b"PUT ", b"DELE", b"HEAD", b"OPTI", b"PATC", b"TRAC", b"CONN",
        )
        server_is_http = server_bytes.startswith(b"HTTP/")
        if client_is_http or server_is_http:
            c_msgs = parse_http_messages(client_bytes, True) if client_bytes else []
            s_msgs = parse_http_messages(server_bytes, False) if server_bytes else []
            for msg in c_msgs:
                events.append(("C", format_http_message(msg)))
            for msg in s_msgs:
                events.append(("S", format_http_message(msg)))
            if events:
                return FollowResult(events, "")

    entries: List[Tuple[float, str, bytes]] = []
    for direction in (0, 1):
        letter = "C" if direction == 0 else "S"
        for ts, _rel, payload in flow.segments[direction]:
            entries.append((ts, letter, payload))
    entries.sort(key=lambda item: item[0])
    for _ts, letter, payload in entries:
        if mode == "hex":
            text = format_hexdump(payload[:512])
        else:
            text = _render_ascii(payload)
        events.append((letter, text))
    return FollowResult(events, "")


def follow_events(flow: Flow, mode: str = "ascii", keylog: Any = None) -> List[Tuple[str, str]]:
    """兼容接口：只返回 Follow Stream 事件列表。"""
    return follow_stream(flow, mode, keylog=keylog).events
