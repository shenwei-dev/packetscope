"""基于原始字节的协议解析器（不依赖 Scapy）。

负责把链路层帧解析为结构化字段、协议树（带字节偏移，供十六进制视图高亮）
以及专家信息。解析器必须是健壮的：任何畸形或截断的数据都只能导致降级展示，
不能抛出未捕获异常。
"""
from __future__ import annotations

import hashlib
import ipaddress
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .models import ExpertInfo, FieldNode


class _ParseError(Exception):
    """内部解析失败：表示数据不足以继续解析。"""


@dataclass(slots=True)
class ParsedPacket:
    source: str = "-"
    destination: str = "-"
    protocol: str = "OTHER"
    info: str = ""
    layers: List[str] = field(default_factory=list)
    fields: Dict[str, Any] = field(default_factory=dict)
    tree: List[FieldNode] = field(default_factory=list)
    expert: List[ExpertInfo] = field(default_factory=list)
    payload: bytes = b""
    payload_offset: int = -1


# ----------------------------------------------------------------------
# 基础读取与校验工具
# ----------------------------------------------------------------------
def _u8(data: bytes, off: int) -> int:
    if off < 0 or off >= len(data):
        raise _ParseError("truncated")
    return data[off]


def _u16(data: bytes, off: int) -> int:
    if off < 0 or off + 2 > len(data):
        raise _ParseError("truncated")
    return (data[off] << 8) | data[off + 1]


def _u32(data: bytes, off: int) -> int:
    if off < 0 or off + 4 > len(data):
        raise _ParseError("truncated")
    return struct.unpack_from("!I", data, off)[0]


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _ipv4_str(data: bytes, off: int) -> str:
    if off < 0 or off + 4 > len(data):
        raise _ParseError("truncated")
    return ".".join(str(b) for b in data[off:off + 4])


def _ipv6_str(raw: bytes) -> str:
    try:
        return str(ipaddress.IPv6Address(raw))
    except ValueError:
        return raw.hex()


def _checksum(data: bytes) -> int:
    """RFC 1071 反码和校验。"""
    if len(data) % 2:
        data = data + b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _pseudo_v4(src: bytes, dst: bytes, proto: int, length: int) -> bytes:
    return src + dst + struct.pack("!BBH", 0, proto, length)


def _pseudo_v6(src: bytes, dst: bytes, proto: int, length: int) -> bytes:
    return src + dst + struct.pack("!IHBB", length, 0, 0, proto)


# ----------------------------------------------------------------------
# 入口
# ----------------------------------------------------------------------
def parse_packet(data: bytes, linktype: int = 1) -> ParsedPacket:
    """解析一帧原始字节。linktype 使用 libpcap DLT 编号（1=Ethernet）。"""
    parsed = ParsedPacket()
    if not data:
        parsed.protocol = "OTHER"
        parsed.info = "(空数据包)"
        parsed.layers = ["Raw"]
        return parsed
    try:
        if linktype == 1:
            _parse_ethernet(parsed, data, 0)
        elif linktype == 101:
            _parse_raw_ip(parsed, data, 0)
        elif linktype == 228:
            _parse_ipv4(parsed, data, 0)
        elif linktype == 229:
            _parse_ipv6(parsed, data, 0)
        elif linktype == 0:
            _parse_loopback(parsed, data)
        elif linktype == 113:
            _parse_linux_sll(parsed, data)
        else:
            _parse_raw_ip(parsed, data, 0)
    except _ParseError:
        pass
    except Exception:
        # 解析器健壮性兜底：畸形包按原始字节展示，不影响抓包线程。
        parsed.expert.append(ExpertInfo("Warning", "数据包解析异常，已按原始字节显示"))

    if not parsed.layers:
        parsed.layers = ["Raw"]
    if not parsed.protocol:
        parsed.protocol = "OTHER"
    if not parsed.info:
        parsed.info = f"Raw ({len(data)} 字节)"
    return parsed


# ----------------------------------------------------------------------
# 链路层
# ----------------------------------------------------------------------
def _parse_ethernet(parsed: ParsedPacket, data: bytes, base: int) -> None:
    if len(data) - base < 14:
        raise _ParseError("truncated")
    dst = _mac(data[base:base + 6])
    src = _mac(data[base + 6:base + 12])
    ethertype = _u16(data, base + 12)
    children = [
        FieldNode("Destination", dst, base, 6),
        FieldNode("Source", src, base + 6, 6),
        FieldNode("Type", f"0x{ethertype:04X}", base + 12, 2),
    ]
    parsed.fields.update({"eth.src": src, "eth.dst": dst, "eth.type": ethertype})
    parsed.layers.append("Ethernet")
    parsed.tree.append(
        FieldNode("Ethernet II", f"Src: {src}, Dst: {dst}", base, 14, children)
    )
    parsed.source, parsed.destination = src, dst

    pos = base + 14
    while ethertype in (0x8100, 0x88A8, 0x9100):
        if len(data) - pos < 4:
            raise _ParseError("truncated vlan")
        tci = _u16(data, pos)
        inner = _u16(data, pos + 2)
        vlan_id = tci & 0x0FFF
        parsed.fields["vlan.id"] = vlan_id
        parsed.layers.append("VLAN")
        parsed.tree.append(
            FieldNode(
                "802.1Q Virtual LAN",
                f"ID: {vlan_id}",
                pos,
                4,
                [
                    FieldNode("Priority", str((tci >> 13) & 0x7), pos, 2),
                    FieldNode("VLAN ID", str(vlan_id), pos, 2),
                    FieldNode("Type", f"0x{inner:04X}", pos + 2, 2),
                ],
            )
        )
        ethertype = inner
        pos += 4

    if ethertype == 0x0806:
        _parse_arp(parsed, data, pos)
    elif ethertype == 0x0800:
        _parse_ipv4(parsed, data, pos)
    elif ethertype == 0x86DD:
        _parse_ipv6(parsed, data, pos)
    else:
        parsed.protocol = "OTHER"
        parsed.info = f"Ethernet II type=0x{ethertype:04X} len={len(data) - pos}"
        parsed.layers.append("Data")


def _parse_linux_sll(parsed: ParsedPacket, data: bytes) -> None:
    if len(data) < 16:
        raise _ParseError("truncated")
    proto = _u16(data, 14)
    parsed.layers.append("Linux cooked")
    if proto == 0x0800:
        _parse_ipv4(parsed, data, 16)
    elif proto == 0x86DD:
        _parse_ipv6(parsed, data, 16)
    elif proto == 0x0806:
        _parse_arp(parsed, data, 16)
    else:
        parsed.info = f"Linux cooked proto=0x{proto:04X} len={len(data)}"


def _parse_loopback(parsed: ParsedPacket, data: bytes) -> None:
    if len(data) < 4:
        raise _ParseError("truncated")
    if data[0] == 0 and data[1] == 0:
        family = struct.unpack_from("!I", data, 0)[0]
    else:
        family = struct.unpack_from("<I", data, 0)[0]
    parsed.layers.append("Loopback")
    if family == 2:
        _parse_ipv4(parsed, data, 4)
    elif family in (10, 24, 28, 30):
        _parse_ipv6(parsed, data, 4)
    else:
        parsed.info = f"Loopback family={family} len={len(data)}"


def _parse_raw_ip(parsed: ParsedPacket, data: bytes, off: int) -> None:
    if off >= len(data):
        raise _ParseError("empty")
    version = data[off] >> 4
    if version == 4:
        _parse_ipv4(parsed, data, off)
    elif version == 6:
        _parse_ipv6(parsed, data, off)
    else:
        parsed.layers.append("Raw")
        parsed.info = f"Raw ({len(data) - off} 字节)"


# ----------------------------------------------------------------------
# ARP
# ----------------------------------------------------------------------
def _parse_arp(parsed: ParsedPacket, data: bytes, off: int) -> None:
    if len(data) - off < 28:
        raise _ParseError("truncated")
    htype, ptype, hlen, plen, oper = struct.unpack_from("!HHBBH", data, off)
    sha = _mac(data[off + 8:off + 14])
    spa = _ipv4_str(data, off + 14)
    tha = _mac(data[off + 18:off + 24])
    tpa = _ipv4_str(data, off + 24)

    opname = {1: "request", 2: "reply"}.get(oper, str(oper))
    if oper == 1:
        info = f"Who has {tpa}? Tell {spa}"
    elif oper == 2:
        info = f"{spa} is at {sha}"
    else:
        info = f"ARP op={oper}"

    parsed.protocol = "ARP"
    parsed.info = info
    parsed.source, parsed.destination = spa, tpa
    parsed.layers.append("ARP")
    parsed.fields.update(
        {
            "arp.opcode": oper,
            "arp.src.hw_mac": sha,
            "arp.src.proto_ipv4": spa,
            "arp.dst.hw_mac": tha,
            "arp.dst.proto_ipv4": tpa,
        }
    )
    parsed.tree.append(
        FieldNode(
            f"Address Resolution Protocol ({opname})",
            info,
            off,
            28,
            [
                FieldNode("Hardware type", str(htype), off, 2),
                FieldNode("Protocol type", f"0x{ptype:04X}", off + 2, 2),
                FieldNode("Hardware size", str(hlen), off + 4, 1),
                FieldNode("Protocol size", str(plen), off + 5, 1),
                FieldNode("Opcode", f"{oper} ({opname})", off + 6, 2),
                FieldNode("Sender MAC address", sha, off + 8, 6),
                FieldNode("Sender IP address", spa, off + 14, 4),
                FieldNode("Target MAC address", tha, off + 18, 6),
                FieldNode("Target IP address", tpa, off + 24, 4),
            ],
        )
    )


# ----------------------------------------------------------------------
# IPv4 / IPv6
# ----------------------------------------------------------------------
def _parse_ipv4(parsed: ParsedPacket, data: bytes, off: int) -> None:
    if len(data) - off < 20:
        raise _ParseError("truncated")
    v_ihl = data[off]
    version = v_ihl >> 4
    ihl = (v_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(data) - off < ihl:
        raise _ParseError("bad ipv4 header")

    tos = data[off + 1]
    total_len, ident, flags_frag = struct.unpack_from("!HHH", data, off + 2)
    ttl, proto, checksum = struct.unpack_from("!BBH", data, off + 8)
    src_b = data[off + 12:off + 16]
    dst_b = data[off + 16:off + 20]
    src = _ipv4_str(data, off + 12)
    dst = _ipv4_str(data, off + 16)
    flags = flags_frag >> 13
    df = bool(flags & 0x2)
    mf = bool(flags & 0x1)
    frag_off = (flags_frag & 0x1FFF) * 8

    # 头校验和
    header = bytearray(data[off:off + ihl])
    header[10:12] = b"\x00\x00"
    if _checksum(bytes(header)) == checksum:
        parsed.fields["ip.checksum.status"] = "good"
    else:
        # 本机发包常因校验和卸载（offload）在校验前被捕获，不默认报专家错误
        parsed.fields["ip.checksum.status"] = "bad"

    parsed.fields.update(
        {
            "ip.version": 4,
            "ip.hdr_len": ihl,
            "ip.dsfield": tos,
            "ip.len": total_len,
            "ip.id": ident,
            "ip.flags.df": 1 if df else 0,
            "ip.flags.mf": 1 if mf else 0,
            "ip.frag_offset": frag_off,
            "ip.ttl": ttl,
            "ip.proto": proto,
            "ip.checksum": checksum,
            "ip.src": src,
            "ip.dst": dst,
            "ip.addr": [src, dst],
        }
    )
    parsed.source, parsed.destination = src, dst
    parsed.layers.append("IPv4")
    parsed.protocol = "IPv4"
    parsed.info = f"IPv4 {src} → {dst} proto={proto} len={total_len}"
    flag_text = "DF" if df else ""
    header_children = [
        FieldNode("Version", "4", off, 1),
        FieldNode("Header Length", f"{ihl} bytes", off, 1),
        FieldNode("Differentiated Services Field", f"0x{tos:02X}", off + 1, 1),
        FieldNode("Total Length", str(total_len), off + 2, 2),
        FieldNode("Identification", f"0x{ident:04x} ({ident})", off + 4, 2),
        FieldNode("Flags", f"0x{flags:03b}" + (f" ({flag_text})" if flag_text else ""), off + 6, 2),
        FieldNode("Fragment Offset", str(frag_off), off + 6, 2),
        FieldNode("Time to Live", str(ttl), off + 8, 1),
        FieldNode("Protocol", f"{proto} ({_IP_PROTO.get(proto, 'Unknown')})", off + 9, 1),
        FieldNode("Header Checksum", f"0x{checksum:04x}", off + 10, 2),
        FieldNode("Source Address", src, off + 12, 4),
        FieldNode("Destination Address", dst, off + 16, 4),
    ]
    if ihl > 20:
        header_children.append(FieldNode("Options", data[off + 20:off + ihl].hex(), off + 20, ihl - 20))
    parsed.tree.append(
        FieldNode(
            "Internet Protocol Version 4",
            f"Src: {src}, Dst: {dst}",
            off,
            ihl,
            header_children,
        )
    )

    if total_len >= ihl:
        end = min(off + total_len, len(data))
    else:
        end = len(data)
    payload_off = off + ihl

    if frag_off > 0:
        parsed.expert.append(ExpertInfo("Note", f"IPv4 分片：片段偏移 {frag_off} 字节"))
        parsed.info += " [fragment]"
        return
    if mf:
        parsed.expert.append(ExpertInfo("Note", "IPv4 分片：存在后续分片（MF）"))

    complete = (off + total_len <= len(data)) if total_len >= ihl else False
    ip_ctx = ("v4", src_b, dst_b)
    if proto == 6:
        _guard(_parse_tcp, parsed, data, payload_off, end, ip_ctx, complete)
    elif proto == 17:
        _guard(_parse_udp, parsed, data, payload_off, end, ip_ctx, complete)
    elif proto == 1:
        _guard(_parse_icmp, parsed, data, payload_off, end)
    elif proto == 58:
        _guard(_parse_icmpv6, parsed, data, payload_off, end)


_IP_PROTO = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 132: "SCTP"}


def _guard(func, *args) -> None:
    """传输层/应用层解析失败时保持已解析的上层信息。"""
    try:
        func(*args)
    except _ParseError:
        return
    except Exception:
        return


def _parse_ipv6(parsed: ParsedPacket, data: bytes, off: int) -> None:
    if len(data) - off < 40:
        raise _ParseError("truncated")
    first = _u32(data, off)
    if (first >> 28) != 6:
        raise _ParseError("bad ipv6")
    payload_len = _u16(data, off + 4)
    nxt = data[off + 6]
    hlim = data[off + 7]
    src_b = data[off + 8:off + 24]
    dst_b = data[off + 24:off + 40]
    src = _ipv6_str(src_b)
    dst = _ipv6_str(dst_b)
    end = min(off + 40 + payload_len, len(data)) if payload_len else len(data)

    parsed.fields.update(
        {
            "ipv6.version": 6,
            "ipv6.plen": payload_len,
            "ipv6.nxt": nxt,
            "ipv6.hlim": hlim,
            "ipv6.src": src,
            "ipv6.dst": dst,
            "ipv6.addr": [src, dst],
        }
    )
    parsed.source, parsed.destination = src, dst
    parsed.layers.append("IPv6")
    parsed.protocol = "IPv6"
    parsed.info = f"IPv6 {src} → {dst} next={nxt} payload={payload_len}"
    parsed.tree.append(
        FieldNode(
            "Internet Protocol Version 6",
            f"Src: {src}, Dst: {dst}",
            off,
            40,
            [
                FieldNode("Payload Length", str(payload_len), off + 4, 2),
                FieldNode("Next Header", f"{nxt} ({_IP_PROTO.get(nxt, 'Unknown')})", off + 6, 1),
                FieldNode("Hop Limit", str(hlim), off + 7, 1),
                FieldNode("Source Address", src, off + 8, 16),
                FieldNode("Destination Address", dst, off + 24, 16),
            ],
        )
    )

    pos = off + 40
    complete = payload_len == 0 or off + 40 + payload_len <= len(data)
    # 跳过常见扩展头
    for _ in range(8):
        if nxt in (0, 43, 60):
            if pos + 2 > end:
                return
            ext_len = (data[pos + 1] + 1) * 8
            if ext_len <= 0 or pos + ext_len > end:
                return
            nxt = data[pos]
            pos += ext_len
        elif nxt == 44:
            if pos + 8 > end:
                return
            frag = _u16(data, pos + 2)
            if (frag & 0xFFF8) != 0:
                parsed.expert.append(ExpertInfo("Note", "IPv6 分片：非首片段"))
                return
            nxt = data[pos]
            pos += 8
        else:
            break

    ip_ctx = ("v6", src_b, dst_b)
    if nxt == 6:
        _guard(_parse_tcp, parsed, data, pos, end, ip_ctx, complete)
    elif nxt == 17:
        _guard(_parse_udp, parsed, data, pos, end, ip_ctx, complete)
    elif nxt == 58:
        _guard(_parse_icmpv6, parsed, data, pos, end)


# ----------------------------------------------------------------------
# TCP / UDP
# ----------------------------------------------------------------------
_TCP_FLAG_NAMES = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "NS")


def _parse_tcp(
    parsed: ParsedPacket,
    data: bytes,
    off: int,
    end: int,
    ip_ctx: Tuple[str, bytes, bytes],
    complete: bool,
) -> None:
    if end - off < 20:
        raise _ParseError("truncated tcp")
    sport, dport, seq, ack, off_flags, window, checksum, urg = struct.unpack_from(
        "!HHIIHHHH", data, off
    )
    data_off = ((off_flags >> 12) & 0xF) * 4
    flags_val = off_flags & 0x01FF
    if data_off < 20 or off + data_off > end:
        raise _ParseError("bad tcp header")
    payload_off = off + data_off
    payload = data[payload_off:end]
    parsed.payload = payload
    parsed.payload_offset = payload_off

    flag_names = [name for bit, name in enumerate(_TCP_FLAG_NAMES) if flags_val & (1 << bit)]
    flags_text = f"[{', '.join(flag_names)}]" if flag_names else "[]"

    tcp_fields: Dict[str, Any] = {
        "tcp.srcport": sport,
        "tcp.dstport": dport,
        "tcp.port": [sport, dport],
        "tcp.seq": seq,
        "tcp.ack": ack,
        "tcp.seq_raw": seq,
        "tcp.ack_raw": ack,
        "tcp.hdr_len": data_off,
        "tcp.len": len(payload),
        "tcp.window": window,
        "tcp.checksum": checksum,
        "tcp.urgent_pointer": urg,
        "tcp.flags": flags_val,
    }
    for bit, name in enumerate(_TCP_FLAG_NAMES):
        tcp_fields[f"tcp.flags.{name.lower()}"] = 1 if flags_val & (1 << bit) else 0

    # 校验和（仅当整段完整捕获时判定）
    if complete:
        pseudo = (
            _pseudo_v4(ip_ctx[1], ip_ctx[2], 6, end - off)
            if ip_ctx[0] == "v4"
            else _pseudo_v6(ip_ctx[1], ip_ctx[2], 6, end - off)
        )
        ok = _checksum(pseudo + data[off:end]) == 0
        tcp_fields["tcp.checksum.status"] = "good" if ok else "bad"

    options: List[FieldNode] = []
    mss: Optional[int] = None
    ws: Optional[int] = None
    pos = off + 20
    opt_end = off + data_off
    while pos < opt_end:
        kind = data[pos]
        if kind == 0:
            break
        if kind == 1:
            pos += 1
            continue
        if pos + 2 > opt_end:
            break
        olen = data[pos + 1]
        if olen < 2 or pos + olen > opt_end:
            break
        if kind == 2 and olen == 4:
            mss = _u16(data, pos + 2)
            options.append(FieldNode("Maximum segment size", str(mss), pos, olen))
        elif kind == 3 and olen == 3:
            ws = data[pos + 2]
            options.append(FieldNode("Window scale", str(ws), pos, olen))
        elif kind == 4 and olen == 2:
            options.append(FieldNode("SACK permitted", "yes", pos, olen))
        elif kind == 8 and olen == 10:
            tsval, tsecr = struct.unpack_from("!II", data, pos + 2)
            options.append(FieldNode("Timestamps", f"TSval={tsval}, TSecr={tsecr}", pos, olen))
        elif kind == 5:
            options.append(FieldNode("SACK", data[pos + 2:pos + olen].hex(), pos, olen))
        else:
            options.append(FieldNode(f"Option {kind}", data[pos + 2:pos + olen].hex(), pos, olen))
        pos += olen

    tcp_info = f"{flags_text} Seq={seq}"
    if flags_val & 0x10:
        tcp_info += f" Ack={ack}"
    tcp_info += f" Win={window} Len={len(payload)}"
    if mss is not None:
        tcp_info += f" MSS={mss}"
    if ws is not None:
        tcp_info += f" WS={ws}"

    parsed.fields.update(tcp_fields)
    parsed.layers.append("TCP")
    parsed.protocol = "TCP"
    parsed.info = tcp_info

    children = [
        FieldNode("Source Port", str(sport), off, 2),
        FieldNode("Destination Port", str(dport), off + 2, 2),
        FieldNode("Sequence Number", str(seq), off + 4, 4),
        FieldNode("Acknowledgment Number", str(ack), off + 8, 4),
        FieldNode("Header Length", f"{data_off} bytes", off + 12, 1),
        FieldNode("Flags", f"0x{flags_val:03x} ({flags_text[1:-1]})", off + 12, 2),
        FieldNode("Window", str(window), off + 14, 2),
        FieldNode("Checksum", f"0x{checksum:04x}", off + 16, 2),
        FieldNode("Urgent Pointer", str(urg), off + 18, 2),
    ]
    if options:
        children.append(FieldNode("Options", f"({len(options)} 项)", off + 20, data_off - 20, options))
    if payload:
        children.append(FieldNode("Payload", f"{len(payload)} bytes", payload_off, len(payload)))
    parsed.tree.append(
        FieldNode(
            "Transmission Control Protocol",
            f"Src Port: {sport}, Dst Port: {dport}",
            off,
            data_off,
            children,
        )
    )

    if not payload:
        return
    try:
        _dissect_tcp_app(parsed, payload, payload_off, sport, dport, tcp_info)
    except _ParseError:
        parsed.protocol = "TCP"
        parsed.info = tcp_info


def _dissect_tcp_app(
    parsed: ParsedPacket, payload: bytes, poff: int, sport: int, dport: int, tcp_info: str
) -> None:
    if _try_tls(parsed, payload, poff, sport, dport):
        return
    if _try_http(parsed, payload, poff):
        return
    if _try_ssh(parsed, payload, poff):
        return
    if _try_mqtt(parsed, payload, poff, sport, dport):
        return
    if _try_plugin(parsed, payload, poff, sport, dport, "TCP"):
        return
    if 22 in (sport, dport):
        parsed.layers.append("SSH")
        parsed.protocol = "SSH"
        parsed.info = f"SSH: 加密数据 ({len(payload)} 字节)"
        return
    parsed.protocol = "TCP"
    parsed.info = tcp_info


def _parse_udp(
    parsed: ParsedPacket,
    data: bytes,
    off: int,
    end: int,
    ip_ctx: Tuple[str, bytes, bytes],
    complete: bool,
) -> None:
    if end - off < 8:
        raise _ParseError("truncated udp")
    sport, dport, ulen, checksum = struct.unpack_from("!HHHH", data, off)
    payload_len = max(ulen - 8, 0)
    payload_off = off + 8
    payload_end = min(off + ulen, end) if ulen >= 8 else end
    payload = data[payload_off:payload_end]
    parsed.payload = payload
    parsed.payload_offset = payload_off

    udp_fields: Dict[str, Any] = {
        "udp.srcport": sport,
        "udp.dstport": dport,
        "udp.port": [sport, dport],
        "udp.length": ulen,
        "udp.checksum": checksum,
    }
    if complete and checksum != 0:
        pseudo = (
            _pseudo_v4(ip_ctx[1], ip_ctx[2], 17, ulen)
            if ip_ctx[0] == "v4"
            else _pseudo_v6(ip_ctx[1], ip_ctx[2], 17, ulen)
        )
        seg = data[off:off + ulen] if off + ulen <= len(data) else None
        if seg is not None:
            ok = _checksum(pseudo + seg) == 0
            udp_fields["udp.checksum.status"] = "good" if ok else "bad"
        else:
            udp_fields["udp.checksum.status"] = "unverified"
    else:
        udp_fields["udp.checksum.status"] = "disabled" if checksum == 0 else "unverified"

    parsed.fields.update(udp_fields)
    parsed.layers.append("UDP")
    parsed.protocol = "UDP"
    parsed.info = f"{sport} → {dport} Len={payload_len}"
    parsed.tree.append(
        FieldNode(
            "User Datagram Protocol",
            f"Src Port: {sport}, Dst Port: {dport}",
            off,
            8,
            [
                FieldNode("Source Port", str(sport), off, 2),
                FieldNode("Destination Port", str(dport), off + 2, 2),
                FieldNode("Length", str(ulen), off + 4, 2),
                FieldNode("Checksum", f"0x{checksum:04x}", off + 6, 2),
            ],
        )
    )
    if not payload:
        return
    try:
        _dissect_udp_app(parsed, payload, payload_off, sport, dport)
    except _ParseError:
        parsed.protocol = "UDP"


def _dissect_udp_app(parsed: ParsedPacket, payload: bytes, poff: int, sport: int, dport: int) -> None:
    ports = (sport, dport)
    if 53 in ports or 5353 in ports:
        if _try_dns(parsed, payload, poff):
            return
    if 67 in ports or 68 in ports:
        if _try_dhcp(parsed, payload, poff):
            return
    if 123 in ports:
        if _try_ntp(parsed, payload, poff):
            return
    if _try_plugin(parsed, payload, poff, sport, dport, "UDP"):
        return
    parsed.protocol = "UDP"


def _try_plugin(
    parsed: ParsedPacket, payload: bytes, poff: int, sport: int, dport: int, transport: str
) -> bool:
    """调用插件注册表分析应用层载荷；命中则把结果合并进 ParsedPacket。"""
    if not payload:
        return False
    try:
        from .plugins import coerce_node, ensure_default_plugins

        registry = ensure_default_plugins()
        if not registry.names():
            return False
        context = {
            "sport": sport,
            "dport": dport,
            "transport": transport,
            "src": parsed.source,
            "dst": parsed.destination,
            "offset": poff,
            "length": len(payload),
        }
        result = registry.analyze(payload, context)
    except Exception:
        return False
    if result is None:
        return False
    protocol = result.protocol or "PLUGIN"
    info = result.info or protocol
    parsed.protocol = protocol
    parsed.info = info
    parsed.layers.append(protocol)
    for key, value in (result.fields or {}).items():
        parsed.fields[key] = value
    try:
        children = [coerce_node(node) for node in (result.nodes or [])]
    except Exception:
        children = []
    parsed.tree.append(FieldNode(f"{protocol} (plugin)", info, poff, len(payload), children))
    for item in result.expert or []:
        if isinstance(item, ExpertInfo):
            parsed.expert.append(item)
        elif isinstance(item, (tuple, list)) and len(item) >= 2:
            parsed.expert.append(ExpertInfo(str(item[0]), str(item[1])))
    return True


# ----------------------------------------------------------------------
# ICMP
# ----------------------------------------------------------------------
_ICMP_TYPES = {
    0: "Echo (ping) reply",
    3: "Destination unreachable",
    4: "Source quench",
    5: "Redirect",
    8: "Echo (ping) request",
    11: "Time-to-live exceeded",
    12: "Parameter problem",
    13: "Timestamp request",
    14: "Timestamp reply",
}
_ICMP_UNREACH = {0: "net unreachable", 1: "host unreachable", 3: "port unreachable", 4: "fragmentation needed", 13: "communication administratively prohibited"}
_ICMPV6_TYPES = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 128: "Echo (ping) request", 129: "Echo (ping) reply", 133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation", 136: "Neighbor advertisement"}


def _parse_icmp(parsed: ParsedPacket, data: bytes, off: int, end: int) -> None:
    if end - off < 8:
        raise _ParseError("truncated icmp")
    itype, code, checksum = struct.unpack_from("!BBH", data, off)
    rest = _u32(data, off + 4)
    name = _ICMP_TYPES.get(itype, f"Type {itype}")
    if itype in (0, 8):
        ident = rest >> 16
        seq = rest & 0xFFFF
        info = f"{name} id=0x{ident:04x}, seq={seq}"
    elif itype == 3:
        info = f"{name} ({_ICMP_UNREACH.get(code, f'code {code}')})"
    else:
        info = f"{name} code={code}"
    parsed.fields.update({"icmp.type": itype, "icmp.code": code, "icmp.checksum": checksum})
    if itype == 3:
        parsed.expert.append(ExpertInfo("Note", f"ICMP 不可达：{_ICMP_UNREACH.get(code, code)}"))
    parsed.layers.append("ICMP")
    parsed.protocol = "ICMP"
    parsed.info = info
    parsed.tree.append(
        FieldNode(
            f"Internet Control Message Protocol ({name})",
            info,
            off,
            min(end - off, len(data) - off),
            [
                FieldNode("Type", f"{itype} ({name})", off, 1),
                FieldNode("Code", str(code), off + 1, 1),
                FieldNode("Checksum", f"0x{checksum:04x}", off + 2, 2),
            ],
        )
    )


def _parse_icmpv6(parsed: ParsedPacket, data: bytes, off: int, end: int) -> None:
    if end - off < 8:
        raise _ParseError("truncated icmpv6")
    itype, code, checksum = struct.unpack_from("!BBH", data, off)
    name = _ICMPV6_TYPES.get(itype, f"Type {itype}")
    info = f"{name} code={code}"
    parsed.fields.update({"icmpv6.type": itype, "icmpv6.code": code})
    parsed.layers.append("ICMPv6")
    parsed.protocol = "ICMPv6"
    parsed.info = info
    parsed.tree.append(
        FieldNode(
            f"Internet Control Message Protocol v6 ({name})",
            info,
            off,
            min(end - off, len(data) - off),
            [
                FieldNode("Type", f"{itype} ({name})", off, 1),
                FieldNode("Code", str(code), off + 1, 1),
                FieldNode("Checksum", f"0x{checksum:04x}", off + 2, 2),
            ],
        )
    )


# ----------------------------------------------------------------------
# DNS
# ----------------------------------------------------------------------
_QTYPE = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 65: "HTTPS", 255: "ANY"}
_RCODE = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def _dns_read_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    pos = offset
    end = offset
    jumped = False
    for _ in range(128):
        if pos >= len(data):
            raise _ParseError("dns name")
        length = data[pos]
        if length == 0:
            pos += 1
            if not jumped:
                end = pos
            return (".".join(labels) if labels else "."), end
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(data):
                raise _ParseError("dns pointer")
            ptr = ((length & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                end = pos + 2
            jumped = True
            pos = ptr
            if pos >= len(data):
                raise _ParseError("dns pointer out of range")
            continue
        if length & 0xC0:
            raise _ParseError("dns label")
        pos += 1
        if pos + length > len(data):
            raise _ParseError("dns label truncated")
        labels.append(data[pos:pos + length].decode("ascii", "replace"))
        pos += length
    raise _ParseError("dns name loop")


def _dns_rr(data: bytes, pos: int) -> Tuple[Tuple[str, int, int, int, str], int]:
    name, pos = _dns_read_name(data, pos)
    if pos + 10 > len(data):
        raise _ParseError("dns rr")
    rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", data, pos)
    pos += 10
    if pos + rdlen > len(data):
        raise _ParseError("dns rdata")
    rdata = data[pos:pos + rdlen]
    if rtype == 1 and rdlen == 4:
        value = ".".join(str(b) for b in rdata)
    elif rtype == 28 and rdlen == 16:
        value = _ipv6_str(rdata)
    elif rtype in (2, 5, 12):
        value, _ = _dns_read_name(data, pos)
    elif rtype == 15 and rdlen >= 3:
        pref = _u16(rdata, 0)
        target, _ = _dns_read_name(data, pos + 2)
        value = f"{pref} {target}"
    elif rtype == 16:
        texts: List[str] = []
        p = 0
        while p < len(rdata):
            n = rdata[p]
            p += 1
            texts.append(rdata[p:p + n].decode("utf-8", "replace"))
            p += n
        value = " ".join(texts)
    elif rtype == 33 and rdlen >= 7:
        prio, weight, port = struct.unpack_from("!HHH", rdata, 0)
        target, _ = _dns_read_name(data, pos + 6)
        value = f"{prio} {weight} {port} {target}"
    else:
        value = rdata.hex()
    return (name, rtype, rclass, ttl, value), pos + rdlen


def _try_dns(parsed: ParsedPacket, payload: bytes, poff: int, tcp: bool = False) -> bool:
    try:
        if tcp:
            if len(payload) < 2:
                return False
            msg = payload[2:2 + _u16(payload, 0)]
            base = poff + 2
        else:
            msg = payload
            base = poff
        if len(msg) < 12:
            return False
        ident, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", msg, 0)
        if qd > 32 or an > 256 or ns > 256 or ar > 256:
            return False
        pos = 12
        questions: List[Tuple[str, int, int, int]] = []
        for _ in range(qd):
            qname, pos = _dns_read_name(msg, pos)
            if pos + 4 > len(msg):
                raise _ParseError("dns question")
            qtype, qclass = struct.unpack_from("!HH", msg, pos)
            questions.append((qname, qtype, qclass, pos))
            pos += 4
        answers: List[Tuple[str, int, int, int, str]] = []
        for _ in range(an):
            rr, pos = _dns_rr(msg, pos)
            answers.append(rr)
        authorities: List[Tuple[str, int, int, int, str]] = []
        for _ in range(ns):
            rr, pos = _dns_rr(msg, pos)
            authorities.append(rr)
        additionals: List[Tuple[str, int, int, int, str]] = []
        for _ in range(ar):
            rr, pos = _dns_rr(msg, pos)
            additionals.append(rr)
    except (_ParseError, struct.error):
        return False

    qr = (flags >> 15) & 1
    opcode = (flags >> 11) & 0xF
    aa = (flags >> 10) & 1
    tc = (flags >> 9) & 1
    rd = (flags >> 8) & 1
    ra = (flags >> 7) & 1
    rcode = flags & 0xF
    rcode_name = _RCODE.get(rcode, str(rcode))

    # 简单的启发式：非 53 端口时要求问答结构合理
    if not questions and not answers and opcode != 5:
        return False

    qname = questions[0][0] if questions else ""
    qtype = questions[0][1] if questions else 0
    qtype_name = _QTYPE.get(qtype, str(qtype)) if questions else ""
    if qr:
        info = f"Standard query response 0x{ident:04x}"
    else:
        info = f"Standard query 0x{ident:04x}"
    if questions:
        info += f" {qtype_name} {qname}"
        if len(questions) > 1:
            info += f" (+{len(questions) - 1})"
    if answers and qr:
        info += " " + " ".join(
            f"{_QTYPE.get(r[1], str(r[1]))} {r[4]}" for r in answers[:6]
        )
        if len(answers) > 6:
            info += f" (+{len(answers) - 6} more)"
    if rcode:
        info += f" {rcode_name}"

    fields: Dict[str, Any] = {
        "dns.id": ident,
        "dns.flags.response": qr,
        "dns.flags.opcode": opcode,
        "dns.flags.truncated": tc,
        "dns.flags.recdesired": rd,
        "dns.flags.recavail": ra,
        "dns.rcode": rcode,
        "dns.count.queries": qd,
        "dns.count.answers": an,
        "dns.count.authority": ns,
        "dns.count.additional": ar,
    }
    if questions:
        fields["dns.qname"] = qname
        fields["dns.qtype"] = qtype_name
    if answers:
        fields["dns.answer"] = [r[4] for r in answers]

    children: List[FieldNode] = [
        FieldNode("Transaction ID", f"0x{ident:04x}", base, 2),
        FieldNode(
            "Flags",
            f"0x{flags:04x} (Response={qr}, Opcode={opcode}, TC={tc}, RD={rd}, RA={ra}, Rcode={rcode_name})",
            base + 2,
            2,
            [
                FieldNode("Response", str(qr), base + 2, 2),
                FieldNode("Opcode", str(opcode), base + 2, 2),
                FieldNode("Recursion desired", str(rd), base + 2, 2),
                FieldNode("Recursion available", str(ra), base + 2, 2),
                FieldNode("Reply code", f"{rcode} ({rcode_name})", base + 3, 1),
            ],
        ),
        FieldNode("Questions", str(qd), base + 4, 2),
        FieldNode("Answer RRs", str(an), base + 6, 2),
        FieldNode("Authority RRs", str(ns), base + 8, 2),
        FieldNode("Additional RRs", str(ar), base + 10, 2),
    ]
    if questions:
        qchildren: List[FieldNode] = []
        for name, qt, qc, qoff in questions:
            qchildren.append(
                FieldNode(
                    name,
                    f"type {_QTYPE.get(qt, str(qt))}, class {qc}",
                    base + qoff,
                    4,
                    [
                        FieldNode("Name", name, base + 12, max(qoff - 12, 0)),
                        FieldNode("Type", f"{_QTYPE.get(qt, str(qt))} ({qt})", base + qoff, 2),
                        FieldNode("Class", str(qc), base + qoff + 2, 2),
                    ],
                )
            )
        children.append(FieldNode("Queries", f"{qd} 条", base + 12, 0, qchildren))
    if answers:
        achildren: List[FieldNode] = []
        for name, rt, rc, ttl, value in answers:
            achildren.append(
                FieldNode(
                    name,
                    f"{_QTYPE.get(rt, str(rt))} {value} TTL={ttl}",
                    -1,
                    0,
                    [
                        FieldNode("Name", name),
                        FieldNode("Type", _QTYPE.get(rt, str(rt))),
                        FieldNode("TTL", str(ttl)),
                        FieldNode("Data", value),
                    ],
                )
            )
        children.append(FieldNode("Answers", f"{an} 条", -1, 0, achildren))
    if authorities:
        children.append(
            FieldNode(
                "Authoritative nameservers",
                str(ns),
                -1,
                0,
                [
                    FieldNode(name, f"{_QTYPE.get(rt, str(rt))} {value}")
                    for name, rt, rc, ttl, value in authorities[:16]
                ],
            )
        )
    if additionals:
        children.append(
            FieldNode(
                "Additional records",
                str(ar),
                -1,
                0,
                [
                    FieldNode(name, f"{_QTYPE.get(rt, str(rt))} {value}")
                    for name, rt, rc, ttl, value in additionals[:16]
                ],
            )
        )

    label = "Domain Name System (response)" if qr else "Domain Name System (query)"
    parsed.tree.append(FieldNode(label, info, base, len(msg), children))
    parsed.fields.update(fields)
    parsed.layers.append("DNS")
    parsed.protocol = "DNS"
    parsed.info = info
    if rcode in (2, 3, 5):
        parsed.expert.append(ExpertInfo("Warning", f"DNS 响应异常：{rcode_name}" + (f"（{qname}）" if qname else "")))
    if tc:
        parsed.expert.append(ExpertInfo("Note", "DNS 响应被截断（TC 标志）"))
    return True


# ----------------------------------------------------------------------
# HTTP
# ----------------------------------------------------------------------
_HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "CONNECT"}


def _try_http(parsed: ParsedPacket, payload: bytes, poff: int) -> bool:
    # 收集头部行并记录偏移
    lines: List[Tuple[int, str]] = []
    pos = 0
    total = len(payload)
    while pos < total and len(lines) < 128:
        nl = payload.find(b"\n", pos)
        if nl == -1:
            line_b = payload[pos:]
            next_pos = total
        else:
            line_b = payload[pos:nl]
            next_pos = nl + 1
        if line_b.endswith(b"\r"):
            line_b = line_b[:-1]
        if not line_b:
            break
        lines.append((pos, line_b.decode("latin-1")))
        pos = next_pos
    if not lines:
        return False
    first_off, first = lines[0]
    parts = first.split(" ", 2)
    is_req = (
        len(parts) == 3
        and parts[0] in _HTTP_METHODS
        and parts[2].startswith("HTTP/")
    )
    is_resp = (
        len(parts) >= 2
        and parts[0].startswith("HTTP/")
        and len(parts[1]) == 3
        and parts[1].isdigit()
    )
    if not (is_req or is_resp):
        return False

    headers: List[Tuple[str, str, int, int]] = []
    for line_off, line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name = name.strip()
        value = value.strip()
        if name:
            headers.append((name, value, poff + line_off, len(line)))

    header_map: Dict[str, str] = {}
    for name, value, _, _ in headers:
        header_map.setdefault(name.lower(), value)

    fields: Dict[str, Any] = {}
    children: List[FieldNode] = [
        FieldNode("First line", first, poff + first_off, len(first)),
    ]
    for name, value, hoff, hlen in headers:
        children.append(
            FieldNode(
                name,
                value,
                hoff,
                hlen,
                [
                    FieldNode("Header Name", name, hoff, len(name)),
                    FieldNode("Header Value", value, hoff, hlen),
                ],
            )
        )

    if is_req:
        method, uri, version = parts
        fields.update(
            {
                "http.request": 1,
                "http.response": 0,
                "http.request.method": method,
                "http.request.uri": uri,
                "http.request.version": version,
            }
        )
        if "host" in header_map:
            fields["http.host"] = header_map["host"]
        if "user-agent" in header_map:
            fields["http.user_agent"] = header_map["user-agent"]
        if "content-type" in header_map:
            fields["http.content_type"] = header_map["content-type"]
        info = f"{method} {uri} {version}"
        label = "Hypertext Transfer Protocol"
        proto = "HTTP"
    else:
        version = parts[0]
        code = int(parts[1])
        reason = parts[2].strip() if len(parts) > 2 else ""
        fields.update(
            {
                "http.response": 1,
                "http.request": 0,
                "http.response.code": code,
                "http.response.version": version,
            }
        )
        if "content-type" in header_map:
            fields["http.content_type"] = header_map["content-type"]
        if "server" in header_map:
            fields["http.server"] = header_map["server"]
        info = f"{version} {code} {reason}".strip()
        label = "Hypertext Transfer Protocol"
        proto = "HTTP"
        if code >= 500:
            parsed.expert.append(ExpertInfo("Warning", f"HTTP 服务器错误：{code}"))
        elif code >= 400:
            parsed.expert.append(ExpertInfo("Note", f"HTTP 客户端错误：{code}"))

    # 头部之后的内容长度
    head_end = payload.find(b"\r\n\r\n")
    body_off = head_end + 4 if head_end != -1 else -1
    if body_off != -1 and body_off < len(payload):
        children.append(
            FieldNode("Body", f"{len(payload) - body_off} bytes", poff + body_off, len(payload) - body_off)
        )

    parsed.tree.append(FieldNode(label, info, poff, len(payload), children))
    parsed.fields.update(fields)
    parsed.layers.append(proto)
    parsed.protocol = proto
    parsed.info = info
    return True


# ----------------------------------------------------------------------
# TLS
# ----------------------------------------------------------------------
_TLS_CTYPE = {20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data", 24: "Heartbeat"}
_TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
_TLS_ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure", 42: "bad_certificate", 47: "illegal_parameter", 48: "unknown_ca", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version", 80: "internal_error", 90: "user_canceled", 112: "unrecognized_name", 116: "certificate_required"}
_TLS_HS_TYPES = {0: "Hello Request", 1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 5: "End of Early Data", 8: "Encrypted Extensions", 11: "Certificate", 12: "Server Key Exchange", 13: "Certificate Request", 14: "Server Hello Done", 15: "Certificate Verify", 16: "Client Key Exchange", 20: "Finished", 24: "Key Update"}
_TLS_EXT_NAMES = {0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats", 13: "signature_algorithms", 16: "application_layer_protocol_negotiation", 18: "signed_certificate_timestamp", 21: "padding", 23: "extended_master_secret", 27: "compress_certificate", 35: "session_ticket", 43: "supported_versions", 45: "psk_key_exchange_modes", 51: "key_share", 65281: "renegotiation_info"}


def _is_grease(value: int) -> bool:
    return (value & 0x0F0F) == 0x0A0A


def _tls_version_name(value: int) -> str:
    return _TLS_VERSIONS.get(value, f"0x{value:04x}")


def _tls_ext_sni(data: bytes) -> Optional[str]:
    if len(data) < 2:
        return None
    total = _u16(data, 0)
    pos = 2
    end = min(2 + total, len(data))
    while pos + 3 <= end:
        ntype = data[pos]
        nlen = _u16(data, pos + 1)
        pos += 3
        if pos + nlen > len(data):
            return None
        if ntype == 0:
            return data[pos:pos + nlen].decode("ascii", "replace")
        pos += nlen
    return None


def _tls_ext_alpn(data: bytes) -> Optional[str]:
    if len(data) < 2:
        return None
    total = _u16(data, 0)
    pos = 2
    end = min(2 + total, len(data))
    protos: List[str] = []
    while pos + 1 <= end:
        nlen = data[pos]
        pos += 1
        if pos + nlen > len(data):
            break
        protos.append(data[pos:pos + nlen].decode("ascii", "replace"))
        pos += nlen
    return ",".join(protos) if protos else None


def _tls_ext_versions(data: bytes, server: bool = False) -> List[int]:
    if server:
        if len(data) >= 2:
            return [_u16(data, 0)]
        return []
    if len(data) < 1:
        return []
    n = data[0]
    return [_u16(data, 1 + i) for i in range(0, n - 1, 2)]


def _tls_ext_groups(data: bytes) -> List[int]:
    if len(data) < 2:
        return []
    total = _u16(data, 0)
    return [_u16(data, 2 + i) for i in range(0, min(total, len(data) - 2) - 1, 2)]


def _tls_ext_point_formats(data: bytes) -> List[int]:
    if len(data) < 1:
        return []
    n = data[0]
    return list(data[1:1 + n])


def _tls_parse_client_hello(hs: bytes, base: int) -> Dict[str, Any]:
    if len(hs) < 34:
        raise _ParseError("client hello")
    ver = _u16(hs, 0)
    pos = 34  # version(2) + random(32)
    sid_len = _u8(hs, pos)
    pos += 1 + sid_len
    cs_len = _u16(hs, pos)
    pos += 2
    if pos + cs_len > len(hs):
        raise _ParseError("cipher suites")
    ciphers = [_u16(hs, pos + i) for i in range(0, cs_len - 1, 2)]
    pos += cs_len
    comp_len = _u8(hs, pos)
    pos += 1 + comp_len
    if pos > len(hs):
        raise _ParseError("compression")

    exts: List[Tuple[int, bytes, int]] = []
    if pos + 2 <= len(hs):
        ext_total = _u16(hs, pos)
        pos += 2
        end = min(pos + ext_total, len(hs))
        while pos + 4 <= end:
            etype = _u16(hs, pos)
            elen = _u16(hs, pos + 2)
            eoff = pos + 4
            if eoff + elen > len(hs):
                break
            exts.append((etype, hs[eoff:eoff + elen], base + eoff))
            pos = eoff + elen

    sni = alpn = None
    versions: List[int] = []
    groups: List[int] = []
    points: List[int] = []
    ext_children: List[FieldNode] = []
    for etype, edata, eoff in exts:
        if etype == 0:
            sni = _tls_ext_sni(edata)
            ext_children.append(FieldNode("server_name", sni or "", eoff, len(edata)))
        elif etype == 16:
            alpn = _tls_ext_alpn(edata)
            ext_children.append(FieldNode("application_layer_protocol_negotiation", alpn or "", eoff, len(edata)))
        elif etype == 43:
            versions = _tls_ext_versions(edata)
            ext_children.append(
                FieldNode(
                    "supported_versions",
                    ", ".join(_tls_version_name(v) for v in versions),
                    eoff,
                    len(edata),
                )
            )
        elif etype == 10:
            groups = _tls_ext_groups(edata)
            ext_children.append(FieldNode("supported_groups", ", ".join(f"0x{g:04x}" for g in groups), eoff, len(edata)))
        elif etype == 11:
            points = _tls_ext_point_formats(edata)
            ext_children.append(FieldNode("ec_point_formats", ", ".join(str(p) for p in points), eoff, len(edata)))
        else:
            ext_children.append(
                FieldNode(_TLS_EXT_NAMES.get(etype, f"extension_{etype}"), f"{len(edata)} bytes", eoff, len(edata))
            )

    ja3_ciphers = [c for c in ciphers if not _is_grease(c)]
    ja3_exts = [e[0] for e in exts if not _is_grease(e[0])]
    ja3_groups = [g for g in groups if not _is_grease(g)]
    ja3_str = "{},{},{},{},{}".format(
        ver,
        "-".join(str(c) for c in ja3_ciphers),
        "-".join(str(e) for e in ja3_exts),
        "-".join(str(g) for g in ja3_groups),
        "-".join(str(p) for p in points),
    )
    ja3 = hashlib.md5(ja3_str.encode("ascii")).hexdigest()

    children = [
        FieldNode("Handshake Protocol: Client Hello", f"({len(hs)} bytes)", base, len(hs)),
        FieldNode("Version", _tls_version_name(ver), base, 2),
        FieldNode("Random", hs[2:34].hex(), base + 2, 32),
        FieldNode("Session ID Length", str(sid_len), base + 34, 1),
        FieldNode(
            "Cipher Suites",
            f"{len(ciphers)} suites: " + ", ".join(f"0x{c:04x}" for c in ciphers[:8]) + (" ..." if len(ciphers) > 8 else ""),
            base + 35 + sid_len,
            cs_len + 2,
        ),
    ]
    if ext_children:
        children.append(
            FieldNode("Extensions", f"{len(ext_children)} 项", base + 35 + sid_len + cs_len + 1 + comp_len, 0, ext_children)
        )
    return {
        "ver": ver,
        "ciphers": ciphers,
        "exts": exts,
        "sni": sni,
        "alpn": alpn,
        "versions": versions,
        "groups": groups,
        "points": points,
        "ja3": ja3,
        "ja3_str": ja3_str,
        "nodes": children,
    }


def _tls_parse_server_hello(hs: bytes) -> Dict[str, Any]:
    if len(hs) < 38:
        raise _ParseError("server hello")
    ver = _u16(hs, 0)
    pos = 34
    sid_len = _u8(hs, pos)
    pos += 1 + sid_len
    if pos + 3 > len(hs):
        raise _ParseError("server hello")
    cipher = _u16(hs, pos)
    pos += 2
    comp = _u8(hs, pos)
    pos += 1
    selected = ver
    if pos + 2 <= len(hs):
        ext_total = _u16(hs, pos)
        pos += 2
        end = min(pos + ext_total, len(hs))
        while pos + 4 <= end:
            etype = _u16(hs, pos)
            elen = _u16(hs, pos + 2)
            eoff = pos + 4
            if eoff + elen > len(hs):
                break
            if etype == 43 and elen >= 2:
                selected = _u16(hs, eoff)
            pos = eoff + elen
    return {"ver": ver, "selected": selected, "cipher": cipher, "comp": comp}


def _try_tls(parsed: ParsedPacket, payload: bytes, poff: int, sport: int = 0, dport: int = 0) -> bool:
    if len(payload) < 5:
        return False
    ctype = payload[0]
    if ctype not in (20, 21, 22, 23, 24):
        return False
    if payload[1] != 3 or payload[2] > 4:
        return False

    fields: Dict[str, Any] = {}
    info_parts: List[str] = []
    children: List[FieldNode] = []
    experts: List[ExpertInfo] = []
    pos = 0
    parsed_hs = False
    parsed_any = False

    while pos + 5 <= len(payload) and len(children) < 16:
        rtype = payload[pos]
        if rtype not in (20, 21, 22, 23, 24):
            break
        rver = _u16(payload, pos + 1)
        rlen = _u16(payload, pos + 3)
        body_start = pos + 5
        body_end = min(body_start + rlen, len(payload))
        body = payload[body_start:body_end]
        if not body and rtype != 20:
            break
        parsed_any = True
        rlabel = _TLS_CTYPE.get(rtype, str(rtype))
        rec_node = FieldNode(
            f"TLS Record: {rlabel}",
            f"Version={_tls_version_name(rver)}, Length={rlen}",
            poff + pos,
            5,
        )
        fields.setdefault("tls.record.content_type", rtype)
        fields.setdefault("tls.record.version", _tls_version_name(rver))

        if rtype == 22 and len(body) >= 4 and not parsed_hs:
            hs_type = body[0]
            hs_len = int.from_bytes(body[1:4], "big")
            hs = body[4:4 + hs_len] if 4 + hs_len <= len(body) else body[4:]
            hs_off = poff + body_start + 4
            hs_name = _TLS_HS_TYPES.get(hs_type, f"Handshake {hs_type}")
            fields["tls.handshake.type"] = hs_type
            hs_node = FieldNode(f"Handshake Protocol: {hs_name}", f"({hs_len} bytes)", poff + body_start, len(body))
            rec_node.children.append(hs_node)
            try:
                if hs_type == 1:
                    ch = _tls_parse_client_hello(hs, hs_off)
                    fields["tls.handshake.version"] = _tls_version_name(ch["ver"])
                    if ch["sni"] is not None:
                        fields["tls.sni"] = ch["sni"]
                        fields["tls.handshake.extensions_server_name"] = ch["sni"]
                    if ch["alpn"] is not None:
                        fields["tls.handshake.extensions_alpn_str"] = ch["alpn"]
                    fields["tls.ja3"] = ch["ja3"]
                    fields["tls.ja3.string"] = ch["ja3_str"]
                    if ch["versions"]:
                        fields["tls.handshake.supported_versions"] = ",".join(_tls_version_name(v) for v in ch["versions"])
                    hs_node.children.extend(ch["nodes"][1:])
                    desc = "Client Hello"
                    if ch["sni"]:
                        desc += f" (SNI={ch['sni']})"
                    if ch["alpn"]:
                        desc += f" [ALPN={ch['alpn']}]"
                    info_parts.append(desc)
                elif hs_type == 2:
                    sh = _tls_parse_server_hello(hs)
                    fields["tls.handshake.version"] = _tls_version_name(sh["selected"])
                    fields["tls.handshake.ciphersuite"] = f"0x{sh['cipher']:04x}"
                    hs_node.children.extend(
                        [
                            FieldNode("Version", _tls_version_name(sh["selected"]), hs_off, 2),
                            FieldNode("Cipher Suite", f"0x{sh['cipher']:04x}", hs_off + 35, 2),
                        ]
                    )
                    info_parts.append(f"Server Hello (cipher=0x{sh['cipher']:04x})")
                else:
                    info_parts.append(hs_name)
            except (_ParseError, IndexError, ValueError):
                info_parts.append(hs_name)
            parsed_hs = True
        elif rtype == 23:
            info_parts.append(f"Application Data ({len(body)} bytes)")
        elif rtype == 21 and len(body) >= 2:
            level, desc = body[0], body[1]
            level_name = "Fatal" if level == 2 else ("Warning" if level == 1 else str(level))
            desc_name = _TLS_ALERTS.get(desc, str(desc))
            info_parts.append(f"Alert {level_name}: {desc_name}")
            fields["tls.alert.level"] = level
            fields["tls.alert.description"] = desc
            if level == 2:
                experts.append(ExpertInfo("Warning", f"TLS 致命告警：{desc_name}"))
        elif rtype == 20:
            info_parts.append("Change Cipher Spec")
        children.append(rec_node)
        if rlen <= 0:
            break
        pos = body_start + rlen

    if not parsed_any:
        return False

    label = "Transport Layer Security"
    info = " / ".join(info_parts[:3]) if info_parts else "TLS"
    parsed.tree.append(FieldNode(label, info, poff, min(pos, len(payload)), children))
    parsed.fields.update(fields)
    parsed.layers.append("TLS")
    parsed.protocol = "TLS"
    parsed.info = info
    parsed.expert.extend(experts)
    return True


# ----------------------------------------------------------------------
# SSH / DHCP / NTP
# ----------------------------------------------------------------------
def _try_ssh(parsed: ParsedPacket, payload: bytes, poff: int) -> bool:
    if not payload.startswith(b"SSH-"):
        return False
    line = payload.split(b"\n", 1)[0].rstrip(b"\r")
    text = line.decode("ascii", "replace")
    parsed.layers.append("SSH")
    parsed.protocol = "SSH"
    parsed.info = f"{text}"
    parsed.fields["ssh.protocol"] = text
    parsed.tree.append(
        FieldNode(
            "SSH Protocol",
            text,
            poff,
            min(len(payload), 64),
            [FieldNode("Protocol Version", text, poff, len(line))],
        )
    )
    return True


_DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}


def _try_dhcp(parsed: ParsedPacket, payload: bytes, poff: int) -> bool:
    if len(payload) < 240:
        return False
    if struct.unpack_from("!I", payload, 236)[0] != 0x63825363:
        return False
    op = payload[0]
    xid = struct.unpack_from("!I", payload, 4)[0]
    yiaddr = ".".join(str(b) for b in payload[16:20])
    mac = _mac(payload[28:34])
    options: Dict[int, bytes] = {}
    pos = 240
    while pos < len(payload):
        code = payload[pos]
        pos += 1
        if code == 0:
            continue
        if code == 255:
            break
        if pos >= len(payload):
            break
        olen = payload[pos]
        pos += 1
        options[code] = payload[pos:pos + olen]
        pos += olen
    msg_type = options.get(53, b"\x00")[0]
    msg_name = _DHCP_TYPES.get(msg_type, str(msg_type))
    option_nodes = []
    for code, value in options.items():
        text = value.hex()
        if code == 53:
            text = f"{msg_type} ({msg_name})"
        elif code in (50, 54) and len(value) == 4:
            text = ".".join(str(b) for b in value)
        elif code == 12:
            text = value.decode("utf-8", "replace")
        option_nodes.append(FieldNode(f"Option {code}", text, poff + 240, 0))
    info = f"DHCP {msg_name} 0x{xid:08x}"
    parsed.layers.append("DHCP")
    parsed.protocol = "DHCP"
    parsed.info = info
    parsed.fields.update(
        {
            "dhcp.option.dhcp": msg_type,
            "dhcp.id": f"0x{xid:08x}",
            "dhcp.ip.your": yiaddr,
            "dhcp.hw.mac_addr": mac,
        }
    )
    if 12 in options:
        parsed.fields["dhcp.hostname"] = options[12].decode("utf-8", "replace")
    parsed.tree.append(
        FieldNode(
            f"Dynamic Host Configuration Protocol ({msg_name})",
            info,
            poff,
            len(payload),
            [
                FieldNode("Message type", f"{msg_type} ({msg_name})", poff, 0),
                FieldNode("Transaction ID", f"0x{xid:08x}", poff + 4, 4),
                FieldNode("Client MAC address", mac, poff + 28, 6),
                FieldNode("Your (client) IP address", yiaddr, poff + 16, 4),
                FieldNode("Options", f"{len(options)} 项", poff + 240, len(payload) - 240, option_nodes),
            ],
        )
    )
    return True


_MQTT_TYPES = {
    1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 5: "PUBREC", 6: "PUBREL",
    7: "PUBCOMP", 8: "SUBSCRIBE", 9: "SUBACK", 10: "UNSUBSCRIBE", 11: "UNSUBACK",
    12: "PINGREQ", 13: "PINGRESP", 14: "DISCONNECT", 15: "AUTH",
}


def _mqtt_read_utf8(data: bytes, pos: int) -> Tuple[str, int]:
    if pos + 2 > len(data):
        raise _ParseError("mqtt string")
    length = _u16(data, pos)
    pos += 2
    if pos + length > len(data):
        raise _ParseError("mqtt string truncated")
    return data[pos:pos + length].decode("utf-8", "replace"), pos + length


def _try_mqtt(parsed: ParsedPacket, payload: bytes, poff: int, sport: int, dport: int) -> bool:
    """解析 1883 端口上的 MQTT 控制报文（CONNECT/PUBLISH/SUBSCRIBE 等）。"""
    if 1883 not in (sport, dport) or not payload:
        return False
    first = payload[0]
    mtype = (first >> 4) & 0x0F
    flags = first & 0x0F
    type_name = _MQTT_TYPES.get(mtype)
    if type_name is None:
        return False
    pos = 1
    multiplier = 1
    remaining = 0
    for _ in range(4):
        if pos >= len(payload):
            return False
        byte = payload[pos]
        pos += 1
        remaining += (byte & 0x7F) * multiplier
        if not (byte & 0x80):
            break
        multiplier *= 128
    else:
        return False
    if remaining < 0 or pos + remaining > len(payload):
        return False
    body = payload[pos:pos + remaining]
    body_off = poff + pos
    fields: Dict[str, Any] = {"mqtt.type": mtype, "mqtt.type_name": type_name}
    children: List[FieldNode] = [FieldNode("Message Type", f"{mtype} ({type_name})", poff, 1)]
    info = type_name
    experts: List[ExpertInfo] = []
    try:
        if mtype == 1:  # CONNECT
            p = 0
            proto, p = _mqtt_read_utf8(body, p)
            level = _u8(body, p)
            _flags = _u8(body, p + 1)
            keepalive = _u16(body, p + 2)
            p += 4
            client_id = ""
            if p < len(body):
                client_id, p = _mqtt_read_utf8(body, p)
            fields["mqtt.clientid"] = client_id
            info = f"CONNECT client_id={client_id} proto={proto} v{level}"
            children.extend(
                [
                    FieldNode("Protocol Name", proto, body_off, 0),
                    FieldNode("Protocol Version", str(level), body_off, 0),
                    FieldNode("Keep Alive", str(keepalive), body_off, 0),
                    FieldNode("Client Identifier", client_id, body_off, 0),
                ]
            )
        elif mtype == 3:  # PUBLISH
            qos = (flags >> 1) & 0x03
            retain = flags & 1
            dup = (flags >> 3) & 1
            p = 0
            topic, p = _mqtt_read_utf8(body, p)
            if qos > 0:
                if p + 2 > len(body):
                    raise _ParseError("mqtt packet id")
                p += 2
            msg_len = len(body) - p
            preview = body[p:p + 48].decode("utf-8", "replace")
            fields.update(
                {
                    "mqtt.topic": topic,
                    "mqtt.qos": qos,
                    "mqtt.retain": retain,
                    "mqtt.dup": dup,
                    "mqtt.msg_len": msg_len,
                }
            )
            info = f"PUBLISH topic={topic} qos={qos} retain={retain} len={msg_len}"
            if preview and all(32 <= ord(ch) < 127 or ch in "\r\n\t" for ch in preview):
                info += f' "{preview}"'
            children.extend(
                [
                    FieldNode("Topic Name", topic, body_off, 0),
                    FieldNode("QoS", str(qos), poff, 1),
                    FieldNode("Retain", str(retain), poff, 1),
                    FieldNode("Payload", f"{msg_len} bytes", body_off, 0),
                ]
            )
        elif mtype == 8:  # SUBSCRIBE
            packet_id = _u16(body, 0)
            p = 2
            topics: List[str] = []
            topic_names: List[str] = []
            while p < len(body):
                topic, p = _mqtt_read_utf8(body, p)
                qos = _u8(body, p)
                p += 1
                topic_names.append(topic)
                topics.append(f"{topic} (QoS {qos})")
            fields["mqtt.topic"] = topic_names
            info = "SUBSCRIBE topics=" + ", ".join(topics)
            children.append(FieldNode("Packet Identifier", str(packet_id), body_off, 2))
            for topic in topics:
                children.append(FieldNode("Topic Filter", topic, body_off, 0))
        elif mtype == 10:  # UNSUBSCRIBE
            packet_id = _u16(body, 0)
            p = 2
            topic_names = []
            while p < len(body):
                topic, p = _mqtt_read_utf8(body, p)
                topic_names.append(topic)
            fields["mqtt.topic"] = topic_names
            info = "UNSUBSCRIBE topics=" + ", ".join(topic_names)
            children.append(FieldNode("Packet Identifier", str(packet_id), body_off, 2))
        elif mtype == 2 and len(body) >= 2:  # CONNACK
            session_present = body[0] & 1
            return_code = body[1]
            fields["mqtt.return_code"] = return_code
            info = f"CONNACK return_code={return_code}" + (" (accepted)" if return_code == 0 else "")
            if return_code != 0:
                experts.append(ExpertInfo("Warning", f"MQTT 连接被拒绝，返回码 {return_code}"))
            children.extend(
                [
                    FieldNode("Session Present", str(session_present), body_off, 1),
                    FieldNode("Return Code", str(return_code), body_off + 1, 1),
                ]
            )
        elif mtype in (4, 5, 6, 7, 9, 11) and len(body) >= 2:
            packet_id = _u16(body, 0)
            info = f"{type_name} packet_id={packet_id}"
            children.append(FieldNode("Packet Identifier", str(packet_id), body_off, 2))
    except (_ParseError, IndexError):
        return False

    parsed.protocol = "MQTT"
    parsed.info = info
    parsed.layers.append("MQTT")
    parsed.fields.update(fields)
    parsed.tree.append(
        FieldNode("MQTT (Message Queuing Telemetry Transport)", info, poff, len(payload), children)
    )
    parsed.expert.extend(experts)
    return True


_NTP_MODES = {1: "symmetric active", 2: "symmetric passive", 3: "client", 4: "server", 5: "broadcast", 6: "control", 7: "private"}


def _try_ntp(parsed: ParsedPacket, payload: bytes, poff: int) -> bool:
    if len(payload) < 48:
        return False
    b0 = payload[0]
    version = (b0 >> 3) & 0x7
    mode = b0 & 0x7
    stratum = payload[1]
    mode_name = _NTP_MODES.get(mode, str(mode))
    info = f"NTP v{version} {mode_name}, stratum {stratum}"
    parsed.layers.append("NTP")
    parsed.protocol = "NTP"
    parsed.info = info
    parsed.fields.update({"ntp.flags.version": version, "ntp.flags.mode": mode, "ntp.stratum": stratum})
    parsed.tree.append(
        FieldNode(
            "Network Time Protocol",
            info,
            poff,
            48,
            [
                FieldNode("Version", str(version), poff, 1),
                FieldNode("Mode", f"{mode} ({mode_name})", poff, 1),
                FieldNode("Stratum", str(stratum), poff + 1, 1),
            ],
        )
    )
    return True
