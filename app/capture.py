"""抓包引擎：Npcap 原生采集、文件流式加载、会话跟踪与 pcap 读写。"""
from __future__ import annotations

import ctypes
import os
import platform
import threading
import time
from collections import Counter
from typing import Any, Callable, Dict, List, Optional, Tuple

from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, ICMP, IFACES, IP, Raw, TCP, UDP

from .dissect import parse_packet
from .flows import FlowTracker
from .models import PacketRecord, format_hexdump
from .npcap import NpcapError, NpcapHandle, wpcap_available, wpcap_load_error
from .pcap_io import PcapFileReader, PcapWriter

__all__ = [
    "CaptureEngine",
    "build_packet_record",
    "build_record",
    "capture_readiness",
    "format_hexdump",
    "is_admin",
    "list_interfaces",
    "load_file_records",
]


def is_admin() -> bool:
    """返回当前进程是否具备抓包所需权限（Windows 管理员 / POSIX root 或 CAP_NET_RAW）。"""
    system = platform.system()
    if system == "Windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return True
    except Exception:
        pass
    if system == "Linux":
        try:
            with open("/proc/self/status", "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("CapEff:"):
                        caps = int(line.split()[1], 16)
                        # CAP_NET_RAW(13) 或 CAP_NET_ADMIN(12)
                        return bool(caps & ((1 << 13) | (1 << 12)))
        except Exception:
            return False
    return False


def capture_readiness() -> Tuple[bool, List[str]]:
    """检查实时抓包条件，返回 (是否就绪, 问题描述列表)。"""
    problems: List[str] = []
    if not is_admin():
        if platform.system() == "Windows":
            problems.append("当前进程不是管理员权限；实时抓包必须以管理员身份运行。")
        else:
            problems.append("当前进程缺少抓包权限；实时抓包需要 root 或 CAP_NET_RAW/CAP_NET_ADMIN 权限。")
    if not wpcap_available():
        problems.append(f"未检测到可用的 Npcap/libpcap 库（{wpcap_load_error()}）。")
    return len(problems) == 0, problems


def list_interfaces() -> List[Tuple[str, str]]:
    """返回 (显示名称, Npcap 设备标识) 列表。"""
    interfaces: List[Tuple[str, str]] = []
    try:
        entries = list(IFACES.data.values())
    except Exception:
        entries = []
    for iface in entries:
        friendly = getattr(iface, "name", "") or ""
        description = getattr(iface, "description", "") or ""
        raw = getattr(iface, "network_name", "") or getattr(iface, "name", "")
        if not raw:
            continue
        label = friendly if friendly == description else f"{friendly} | {description}"
        interfaces.append((label.strip(" |") or raw, str(raw)))
    interfaces.sort(key=lambda item: item[0].lower())
    return interfaces


# ----------------------------------------------------------------------
# 记录构建
# ----------------------------------------------------------------------
def build_record(
    data: bytes,
    number: int,
    timestamp: float,
    linktype: int = 1,
    tracker: Optional[FlowTracker] = None,
    orig_len: Optional[int] = None,
) -> PacketRecord:
    """把一帧原始字节解析为 PacketRecord（解析、流跟踪、专家信息一次完成）。"""
    parsed = parse_packet(data, linktype)
    if tracker is not None:
        tracker.process(parsed, number, timestamp, len(data))
    fields = parsed.fields
    fields["protocol"] = parsed.protocol
    fields["frame.number"] = number
    fields["frame.len"] = int(orig_len) if orig_len else len(data)
    fields["frame.time"] = timestamp
    fields["frame.protocols"] = ":".join(parsed.layers)
    if parsed.expert:
        severities: List[str] = []
        for item in parsed.expert:
            if item.severity not in severities:
                severities.append(item.severity)
        fields["expert.severity"] = severities
        fields["expert.message"] = [item.message for item in parsed.expert]
    return PacketRecord(
        number=number,
        timestamp=timestamp,
        source=parsed.source,
        destination=parsed.destination,
        protocol=parsed.protocol,
        length=int(orig_len) if orig_len else len(data),
        info=parsed.info,
        layers=list(parsed.layers),
        raw=data,
        fields=fields,
        tree=parsed.tree,
        expert=parsed.expert,
        linktype=linktype,
    )


def build_packet_record(packet: Any, number: int, tracker: Optional[FlowTracker] = None) -> PacketRecord:
    """兼容接口：将 Scapy Packet 转换为 PacketRecord。"""
    try:
        timestamp = float(getattr(packet, "time", time.time()) or time.time())
    except Exception:
        timestamp = time.time()
    data = bytes(packet)
    return build_record(data, number, timestamp, 1, tracker)


def load_file_records(
    path: str,
    tracker: Optional[FlowTracker] = None,
    on_batch: Optional[Callable[[List[PacketRecord]], None]] = None,
    on_progress: Optional[Callable[[int, int], None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    limit: int = 0,
    batch_size: int = 500,
) -> int:
    """流式读取抓包文件，分批回调构建好的记录；返回读取条数。"""
    if tracker is None:
        tracker = FlowTracker()
    count = 0
    batch: List[PacketRecord] = []
    with PcapFileReader(path) as reader:
        for raw in reader.packets():
            if is_cancelled is not None and is_cancelled():
                break
            if limit and count >= limit:
                break
            count += 1
            record = build_record(raw.data, count, raw.timestamp, raw.linktype, tracker, raw.orig_len)
            batch.append(record)
            if len(batch) >= batch_size:
                if on_batch is not None:
                    on_batch(batch)
                batch = []
                if on_progress is not None:
                    on_progress(reader.position, reader.size)
        if batch and on_batch is not None:
            on_batch(batch)
        if on_progress is not None:
            on_progress(reader.position, reader.size)
    return count


# ----------------------------------------------------------------------
# 演示数据
# ----------------------------------------------------------------------
def _demo_tls_client_hello(sni: str = "example.com") -> bytes:
    host = sni.encode("ascii")
    entry = b"\x00" + len(host).to_bytes(2, "big") + host
    sni_list = len(entry).to_bytes(2, "big") + entry
    sni_ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list

    alpn_entry = b"\x02h2\x08http/1.1"
    alpn_list = len(alpn_entry).to_bytes(2, "big") + alpn_entry
    alpn_ext = b"\x00\x10" + len(alpn_list).to_bytes(2, "big") + alpn_list

    groups_data = b"\x00\x04\x00\x1d\x00\x17"
    groups_ext = b"\x00\x0a" + len(groups_data).to_bytes(2, "big") + groups_data

    versions_data = b"\x04\x03\x04\x03\x03"
    versions_ext = b"\x00\x2b" + len(versions_data).to_bytes(2, "big") + versions_data

    exts = sni_ext + alpn_ext + groups_ext + versions_ext
    ciphers = bytes.fromhex("130113031302c02fc030c02bc02c")
    body = (
        b"\x03\x03"
        + bytes(range(32))
        + b"\x00"
        + len(ciphers).to_bytes(2, "big")
        + ciphers
        + b"\x01\x00"
        + len(exts).to_bytes(2, "big")
        + exts
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


# ----------------------------------------------------------------------
# 抓包引擎
# ----------------------------------------------------------------------
class CaptureEngine:
    """线程安全的抓包、文件加载与会话统计引擎。"""

    def __init__(self, max_packets: int = 500_000) -> None:
        # 兼容旧界面：状态栏读取 _max_packets 作为会话记录上限
        self._max_packets = max_packets
        self.records: List[PacketRecord] = []
        self.tracker = FlowTracker()
        self._on_packet: Optional[Callable[[PacketRecord], None]] = None
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._counter = 0
        self._stats: Dict[str, Any] = {
            "total": 0,
            "bytes": 0,
            "protocols": Counter(),
            "started_at": None,
        }
        self._npcap_stats: Tuple[int, int, int] = (0, 0, 0)
        self._pps = 0.0
        self._bps = 0.0
        self._error = ""
        self._notice = ""
        self._linktype = 1

    # ------------------------------------------------------------------
    # 基础属性
    # ------------------------------------------------------------------
    def set_callback(self, callback: Optional[Callable[[PacketRecord], None]]) -> None:
        self._on_packet = callback

    @property
    def running(self) -> bool:
        return self._running

    # ------------------------------------------------------------------
    # 实时抓包
    # ------------------------------------------------------------------
    def start(
        self,
        iface: str,
        bpf_filter: str = "",
        snaplen: int = 262144,
        promisc: bool = True,
        buffer_mb: int = 16,
    ) -> Tuple[bool, str]:
        """启动实时抓包（Npcap 原生后端）。返回 (是否成功, 错误信息)。"""
        if self._running:
            return False, "抓包已经在运行中。"
        ready, problems = capture_readiness()
        if not ready:
            return False, "；".join(problems)

        handle = NpcapHandle(
            iface,
            bpf_filter=bpf_filter,
            snaplen=snaplen,
            promisc=promisc,
            timeout_ms=100,
            buffer_mb=buffer_mb,
        )
        try:
            handle.open()
        except NpcapError as exc:
            return False, f"启动抓包失败：{exc}"

        with self._lock:
            self._stop_event.clear()
            self._error = ""
            self._notice = ""
            self._linktype = handle.linktype
            self._npcap_stats = (0, 0, 0)
            if self._stats["started_at"] is None:
                self._stats["started_at"] = time.time()
            self._running = True
            thread = threading.Thread(target=self._capture_loop, args=(handle,), daemon=True, name="packetscope-capture")
            self._thread = thread
        thread.start()
        return True, ""

    def _capture_loop(self, handle: NpcapHandle) -> None:
        last_refresh = time.monotonic()
        last_rate_time = time.monotonic()
        with self._lock:
            last_count = self._stats["total"]
            last_bytes = self._stats["bytes"]
        linktype = handle.linktype
        try:
            while not self._stop_event.is_set():
                started = time.monotonic()
                try:
                    packet = handle.read_packet()
                except NpcapError as exc:
                    with self._lock:
                        self._error = str(exc)
                    break
                if packet is not None:
                    timestamp, data, wire_len = packet
                    self._process_frame(data, timestamp, wire_len, linktype)
                else:
                    # 避免极端情况下空转
                    if time.monotonic() - started < 0.002:
                        time.sleep(0.001)

                now = time.monotonic()
                if now - last_refresh >= 0.4:
                    stats = handle.refresh_stats()
                    with self._lock:
                        self._npcap_stats = stats
                        total = self._stats["total"]
                        total_bytes = self._stats["bytes"]
                        dt = now - last_rate_time
                        if dt > 0.05:
                            self._pps = max(0.0, (total - last_count) / dt)
                            self._bps = max(0.0, (total_bytes - last_bytes) * 8.0 / dt)
                            last_rate_time = now
                            last_count = total
                            last_bytes = total_bytes
                        if total >= self._max_packets:
                            self._notice = (
                                f"已达到会话记录上限（{self._max_packets} 条），已自动停止抓包；"
                                "请先保存或清空后再继续。"
                            )
                            self._stop_event.set()
                    last_refresh = now
        except Exception as exc:  # pragma: no cover - 运行时兜底
            with self._lock:
                self._error = f"抓包线程异常：{exc}"
        finally:
            try:
                final_stats = handle.refresh_stats()
                with self._lock:
                    self._npcap_stats = final_stats
            except Exception:
                pass
            try:
                handle.close()
            except Exception:
                pass
            with self._lock:
                self._running = False
                self._thread = None
                self._pps = 0.0
                self._bps = 0.0

    def _process_frame(self, data: bytes, timestamp: float, wire_len: int, linktype: int) -> None:
        with self._lock:
            self._counter += 1
            number = self._counter
        record = build_record(data, number, timestamp, linktype, self.tracker, wire_len or None)
        with self._lock:
            self.records.append(record)
            self._stats["total"] += 1
            self._stats["bytes"] += record.length
            self._stats["protocols"][record.protocol] += 1
        callback = self._on_packet
        if callback is not None:
            try:
                callback(record)
            except Exception:
                pass

    def stop(self) -> None:
        """停止实时抓包。"""
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3.0)
        if not self._running:
            self._pps = 0.0
            self._bps = 0.0

    # ------------------------------------------------------------------
    # 文件读取与保存
    # ------------------------------------------------------------------
    def open_pcap(self, path: str, limit: int = 0) -> Tuple[List[PacketRecord], str]:
        """同步读取 pcap/pcapng 文件并替换当前会话（limit=0 表示不限制）。"""
        self.stop()
        self.clear()
        tracker = FlowTracker()
        records: List[PacketRecord] = []
        try:
            with PcapFileReader(path) as reader:
                for index, raw in enumerate(reader.packets()):
                    if limit and index >= limit:
                        break
                    record = build_record(raw.data, index + 1, raw.timestamp, raw.linktype, tracker, raw.orig_len)
                    records.append(record)
        except Exception as exc:
            return [], f"读取抓包文件失败：{exc}"
        with self._lock:
            self.records = records
            self.tracker = tracker
            self._counter = len(records)
            self._stats = {
                "total": len(records),
                "bytes": sum(record.length for record in records),
                "protocols": Counter(record.protocol for record in records),
                "started_at": time.time(),
            }
            self._linktype = records[0].linktype if records else 1
        return records, ""

    # 后台线程加载时由主线程调用的状态更新接口
    def append_loaded(self, records: List[PacketRecord]) -> None:
        if not records:
            return
        with self._lock:
            self.records.extend(records)
            self._counter = len(self.records)
            for record in records:
                self._stats["total"] += 1
                self._stats["bytes"] += record.length
                self._stats["protocols"][record.protocol] += 1

    def finish_loaded(self, tracker: FlowTracker) -> None:
        with self._lock:
            self.tracker = tracker
            self._stats["started_at"] = time.time()
            if self.records:
                self._linktype = self.records[0].linktype

    def save_pcap(self, path: str) -> Tuple[bool, str]:
        """将当前会话的全部记录保存为 pcap 或 pcapng（按扩展名决定）。"""
        with self._lock:
            records = list(self.records)
        if not records:
            return False, "当前没有可保存的数据包。"
        try:
            with PcapWriter(path, snaplen=262144) as writer:
                for record in records:
                    writer.write(record.timestamp, record.raw, record.linktype, record.length)
            return True, ""
        except Exception as exc:
            return False, f"保存抓包文件失败：{exc}"

    # ------------------------------------------------------------------
    # 演示数据
    # ------------------------------------------------------------------
    def generate_demo(self, count: int = 20) -> int:
        """生成模拟数据包，便于无驱动环境下验证界面与分析逻辑。"""
        base = time.time() - count * 0.01
        generated = 0
        for index in range(count):
            packet = self._make_demo_packet(index)
            timestamp = base + index * 0.01
            data = bytes(packet)
            self._process_frame(data, timestamp, len(data), 1)
            generated += 1
        return generated

    def _make_demo_packet(self, index: int) -> Any:
        client = f"192.168.1.{10 + index % 40}"
        mac_src, mac_dst = "00:11:22:33:44:55", "66:77:88:99:aa:bb"
        layer = index % 8
        if layer == 0:
            return Ether(src=mac_src, dst=mac_dst) / ARP(psrc=client, pdst="192.168.1.1")
        if layer == 1:
            return (
                Ether(src=mac_src, dst=mac_dst)
                / IP(src=client, dst="8.8.8.8")
                / UDP(sport=53000 + index, dport=53)
                / DNS(rd=1, qd=DNSQR(qname="example.com"))
            )
        if layer == 2:
            return (
                Ether(src=mac_dst, dst=mac_src)
                / IP(src="8.8.8.8", dst=client)
                / UDP(sport=53, dport=53000 + index)
                / DNS(
                    id=index,
                    qr=1,
                    qd=DNSQR(qname="example.com"),
                    an=DNSRR(rrname="example.com", rdata="93.184.216.34"),
                )
            )
        if layer == 3:
            return (
                Ether(src=mac_src, dst=mac_dst)
                / IP(src=client, dst="93.184.216.34")
                / TCP(sport=50000 + index, dport=80, flags="S", seq=1000)
            )
        if layer == 4:
            return (
                Ether(src=mac_src, dst=mac_dst)
                / IP(src=client, dst="93.184.216.34")
                / TCP(sport=50000 + index, dport=80, flags="PA", seq=1001, ack=1)
                / Raw(load=f"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: PacketScope\r\n\r\n".encode())
            )
        if layer == 5:
            body = "<html><body>Hello PacketScope</body></html>"
            response = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Server: demo\r\n\r\n"
                + body
            )
            return (
                Ether(src=mac_dst, dst=mac_src)
                / IP(src="93.184.216.34", dst=client)
                / TCP(sport=80, dport=50000 + index, flags="PA", seq=1, ack=1002)
                / Raw(load=response.encode())
            )
        if layer == 6:
            return (
                Ether(src=mac_src, dst=mac_dst)
                / IP(src=client, dst="93.184.216.34")
                / TCP(sport=51000 + index, dport=443, flags="PA", seq=1, ack=1)
                / Raw(load=_demo_tls_client_hello("example.com"))
            )
        return Ether(src=mac_src, dst=mac_dst) / IP(src=client, dst="10.0.0.1") / ICMP()

    # ------------------------------------------------------------------
    # 状态与查询
    # ------------------------------------------------------------------
    def clear(self) -> None:
        """停止抓包并清空当前会话数据。"""
        self.stop()
        with self._lock:
            self.records = []
            self.tracker = FlowTracker()
            self._counter = 0
            self._stats = {
                "total": 0,
                "bytes": 0,
                "protocols": Counter(),
                "started_at": None,
            }
            self._npcap_stats = (0, 0, 0)
            self._pps = 0.0
            self._bps = 0.0
            self._error = ""
            self._notice = ""

    def get_stats(self) -> Dict[str, Any]:
        """返回统计信息快照。"""
        with self._lock:
            recv, drop, ifdrop = self._npcap_stats
            return {
                "total": self._stats["total"],
                "bytes": self._stats["bytes"],
                "protocols": dict(self._stats["protocols"]),
                "started_at": self._stats["started_at"],
                "running": self._running,
                "pps": self._pps,
                "bps": self._bps,
                "recv": recv,
                "drop": drop,
                "ifdrop": ifdrop,
                "error": self._error,
                "notice": self._notice,
                "linktype": self._linktype,
            }

    def conversations(self) -> List[Dict[str, Any]]:
        return self.tracker.conversation_rows()

    def find_flow(self, record: PacketRecord) -> Any:
        return self.tracker.find_flow_for_packet(record.fields, record.source, record.destination)
