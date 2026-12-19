"""pcap 与 pcapng 的流式读写（支持文件与任意字节流，如远程抓包管道）。"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterable, Iterator, List, Optional

__all__ = [
    "RawPacket",
    "PcapFileReader",
    "iter_packets",
    "iter_packets_stream",
    "PcapWriter",
    "write_packets",
]

_MAX_BLOCK = 64 * 1024 * 1024
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
_PCAPNG_IDB = 0x00000001
_PCAPNG_PB = 0x00000002
_PCAPNG_SPB = 0x00000003
_PCAPNG_EPB = 0x00000006


@dataclass(slots=True)
class RawPacket:
    """从抓包文件/流读取或待写入的一帧数据。"""

    timestamp: float
    data: bytes
    linktype: int = 1
    orig_len: int = 0

    def __post_init__(self) -> None:
        if not self.orig_len:
            self.orig_len = len(self.data)


def _parse_pcapng_options(body: bytes, endian: str) -> dict:
    options: dict = {}
    pos = 0
    total = len(body)
    while pos + 4 <= total:
        code, length = struct.unpack_from(endian + "HH", body, pos)
        pos += 4
        if code == 0:
            break
        if pos + length > total:
            break
        options[code] = body[pos:pos + length]
        pos += (length + 3) & ~3
    return options


def _iter_pcap_stream(fh: BinaryIO, magic: bytes) -> Iterator[RawPacket]:
    """经典 pcap 流式解析（调用前已消费 4 字节魔数）。"""
    if len(magic) < 4:
        raise ValueError("文件为空或不是有效的 pcap 文件")
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        raise ValueError("无法识别的 pcap 文件头（仅支持标准 pcap/pcapng）")
    header = fh.read(20)
    if len(header) < 20:
        raise ValueError("pcap 文件头不完整")
    _ver_major, _ver_minor, _zone, _sigfigs, _snaplen, network = struct.unpack(
        endian + "HHiIII", header
    )
    rec_head = struct.Struct(endian + "IIII")
    scale = 1_000_000_000.0 if nano else 1_000_000.0
    while True:
        head = fh.read(16)
        if len(head) < 16:
            break
        ts_sec, ts_frac, incl_len, orig_len = rec_head.unpack(head)
        if incl_len > _MAX_BLOCK:
            break
        data = fh.read(incl_len)
        if len(data) < incl_len:
            break
        yield RawPacket(
            timestamp=ts_sec + ts_frac / scale,
            data=data,
            linktype=network,
            orig_len=orig_len or incl_len,
        )


def _iter_pcapng_stream(fh: BinaryIO, first_block: bytes = b"") -> Iterator[RawPacket]:
    """pcapng 流式解析；first_block 用于传入已读出的首个块类型。"""
    endian = "<"
    interfaces: List[dict] = []
    default_linktype = 1
    pending_type = first_block
    while True:
        if pending_type:
            type_raw = pending_type
            pending_type = b""
        else:
            type_raw = fh.read(4)
        if len(type_raw) < 4:
            break
        if type_raw == _PCAPNG_SHB:
            rest = fh.read(8)
            if len(rest) < 8:
                break
            len_raw, bom = rest[:4], rest[4:8]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                break
            total_len = struct.unpack(endian + "I", len_raw)[0]
            if total_len < 28 or total_len > _MAX_BLOCK or total_len % 4:
                break
            remainder = total_len - 12
            block_rest = fh.read(remainder)
            if len(block_rest) < remainder:
                break
            interfaces = []
            continue

        len_raw = fh.read(4)
        if len(len_raw) < 4:
            break
        total_len = struct.unpack(endian + "I", len_raw)[0]
        if total_len < 12 or total_len > _MAX_BLOCK or total_len % 4:
            break
        body_and_tail = fh.read(total_len - 8)
        if len(body_and_tail) < total_len - 8:
            break
        body = body_and_tail[:-4]
        block_type = struct.unpack(endian + "I", type_raw)[0]

        if block_type == _PCAPNG_IDB:
            if len(body) < 8:
                continue
            linktype, _reserved, snaplen = struct.unpack_from(endian + "HHI", body, 0)
            tsresol = 6
            if len(body) > 8:
                opts = _parse_pcapng_options(body[8:], endian)
                if 9 in opts and opts[9]:
                    tsresol = opts[9][0]
            if tsresol & 0x80:
                factor = 2.0 ** -(tsresol & 0x7F)
            else:
                factor = 10.0 ** (-tsresol)
            interfaces.append({"linktype": linktype, "snaplen": snaplen, "factor": factor})
            if len(interfaces) == 1:
                default_linktype = linktype
        elif block_type == _PCAPNG_EPB:
            if len(body) < 20:
                continue
            iface_id, ts_high, ts_low, caplen, orig_len = struct.unpack_from(
                endian + "IIIII", body, 0
            )
            if caplen > len(body) - 20:
                caplen = len(body) - 20
            data = body[20:20 + caplen]
            iface = interfaces[iface_id] if 0 <= iface_id < len(interfaces) else {"linktype": default_linktype, "factor": 1e-6}
            ts_units = (ts_high << 32) | ts_low
            yield RawPacket(
                timestamp=ts_units * iface["factor"],
                data=data,
                linktype=iface["linktype"],
                orig_len=orig_len or len(data),
            )
        elif block_type == _PCAPNG_SPB:
            if len(body) < 4:
                continue
            orig_len = struct.unpack_from(endian + "I", body, 0)[0]
            iface = interfaces[0] if interfaces else {"linktype": default_linktype, "snaplen": orig_len}
            caplen = min(orig_len, len(body) - 4, iface.get("snaplen") or orig_len)
            data = body[4:4 + caplen]
            yield RawPacket(timestamp=0.0, data=data, linktype=iface.get("linktype", default_linktype), orig_len=orig_len)
        elif block_type == _PCAPNG_PB:
            if len(body) < 20:
                continue
            iface_id, _drops, ts_high, ts_low, caplen, orig_len = struct.unpack_from(
                endian + "HHIIII", body, 0
            )
            if caplen > len(body) - 20:
                caplen = len(body) - 20
            data = body[20:20 + caplen]
            iface = interfaces[iface_id] if 0 <= iface_id < len(interfaces) else {"linktype": default_linktype, "factor": 1e-6}
            ts_units = (ts_high << 32) | ts_low
            yield RawPacket(
                timestamp=ts_units * iface["factor"],
                data=data,
                linktype=iface.get("linktype", default_linktype),
                orig_len=orig_len or len(data),
            )
        else:
            continue


def iter_packets_stream(fh: BinaryIO) -> Iterator[RawPacket]:
    """从任意二进制流读取 pcap/pcapng 数据包（无需 seek，可用于管道/标准输出）。"""
    magic = fh.read(4)
    if len(magic) < 4:
        raise ValueError("数据流为空或不是有效的抓包数据")
    if magic == _PCAPNG_SHB:
        yield from _iter_pcapng_stream(fh, first_block=magic)
    else:
        yield from _iter_pcap_stream(fh, magic)


class PcapFileReader:
    """自动识别经典 pcap / pcapng 的文件读取器。"""

    def __init__(self, path: str) -> None:
        self.path = path
        self.size = os.path.getsize(path)
        self._fh: Optional[BinaryIO] = None
        self._format = ""
        self.linktype = 1

    @property
    def position(self) -> int:
        if self._fh is None:
            return 0
        try:
            return self._fh.tell()
        except Exception:
            return 0

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None

    def __enter__(self) -> "PcapFileReader":
        self._open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _open(self) -> None:
        if self._fh is not None:
            return
        self._fh = open(self.path, "rb")
        magic = self._fh.read(4)
        if len(magic) < 4:
            self.close()
            raise ValueError("文件为空或不是有效的抓包文件")
        self._fh.seek(0)
        self._format = "pcapng" if magic == _PCAPNG_SHB else "pcap"

    def packets(self) -> Iterator[RawPacket]:
        if self._fh is None:
            self._open()
        assert self._fh is not None
        for packet in iter_packets_stream(self._fh):
            self.linktype = packet.linktype
            yield packet

    def __iter__(self) -> Iterator[RawPacket]:
        return self.packets()


def iter_packets(path: str) -> Iterator[RawPacket]:
    with PcapFileReader(path) as reader:
        yield from reader.packets()


class PcapWriter:
    """顺序写 pcap 或 pcapng 文件；pcapng 使用纳秒时间戳。"""

    def __init__(self, path: str, pcapng: Optional[bool] = None, linktype: int = 1, snaplen: int = 262144) -> None:
        if pcapng is None:
            pcapng = path.lower().endswith(".pcapng")
        self.path = path
        self.linktype = linktype
        self.snaplen = snaplen
        self.pcapng = pcapng
        self._fh: Optional[BinaryIO] = None
        self._interface_linktypes: List[int] = []
        self._count = 0

    def __enter__(self) -> "PcapWriter":
        self._open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _open(self) -> None:
        if self._fh is not None:
            return
        self._fh = open(self.path, "wb")
        if self.pcapng:
            self._write_block(0x0A0D0D0A, self._shb_body())
            self._add_interface(self.linktype)
        else:
            self._fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, self.snaplen, self.linktype))

    @staticmethod
    def _shb_body() -> bytes:
        return struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)

    def _write_block(self, block_type: int, body: bytes) -> None:
        assert self._fh is not None
        pad = (-len(body)) % 4
        if pad:
            body += b"\x00" * pad
        total = 12 + len(body)
        self._fh.write(struct.pack("<II", block_type, total) + body + struct.pack("<I", total))

    def _add_interface(self, linktype: int) -> int:
        self._interface_linktypes.append(linktype)
        iface_id = len(self._interface_linktypes) - 1
        body = struct.pack("<HHI", linktype, 0, self.snaplen)
        # if_tsresol = 9（纳秒）
        body += struct.pack("<HH", 9, 1) + bytes([9, 0, 0, 0])
        body += struct.pack("<HH", 0, 0)
        self._write_block(_PCAPNG_IDB, body)
        return iface_id

    def write(self, timestamp: float, data: bytes, linktype: Optional[int] = None, orig_len: Optional[int] = None) -> None:
        if self._fh is None:
            self._open()
        assert self._fh is not None
        wire_len = orig_len or len(data)
        captured = data[:self.snaplen]
        if self.pcapng:
            lt = self.linktype if linktype is None else linktype
            if lt not in self._interface_linktypes:
                iface_id = self._add_interface(lt)
            else:
                iface_id = self._interface_linktypes.index(lt)
            ts_ns = max(0, int(round(timestamp * 1_000_000_000)))
            block = struct.pack(
                "<IIIII",
                iface_id,
                (ts_ns >> 32) & 0xFFFFFFFF,
                ts_ns & 0xFFFFFFFF,
                len(captured),
                wire_len,
            ) + captured
            self._write_block(_PCAPNG_EPB, block)
        else:
            ts_sec = int(timestamp)
            ts_usec = int(round((timestamp - ts_sec) * 1_000_000))
            if ts_usec >= 1_000_000:
                ts_sec += 1
                ts_usec -= 1_000_000
            self._fh.write(struct.pack("<IIII", ts_sec, ts_usec, len(captured), wire_len))
            self._fh.write(captured)
        self._count += 1

    @property
    def count(self) -> int:
        return self._count

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None


def write_packets(path: str, packets: Iterable[RawPacket], pcapng: Optional[bool] = None) -> int:
    writer = PcapWriter(path, pcapng=pcapng)
    with writer:
        for pkt in packets:
            writer.write(pkt.timestamp, pkt.data, pkt.linktype, pkt.orig_len)
    return writer.count
