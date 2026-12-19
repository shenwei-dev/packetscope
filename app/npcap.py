"""libpcap 原生后端封装（Windows 为 Npcap/wpcap.dll，Linux/macOS 为 libpcap）。

通过同一套 libpcap C API 直接收帧、编译 BPF 过滤、读取实时丢包统计。
"""
from __future__ import annotations

import ctypes
import os
import sys
from ctypes import POINTER, byref, c_char_p, c_int, c_uint, c_uint32, c_void_p, string_at, Structure

__all__ = [
    "NpcapError",
    "NpcapHandle",
    "PcapHandle",
    "wpcap_available",
    "wpcap_load_error",
    "load_wpcap",
    "candidate_paths",
]

_PCAP_ERRBUF_SIZE = 256
_PCAP_TSTAMP_PRECISION_NANO = 1


class NpcapError(RuntimeError):
    pass


class _Timeval(Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _PcapPkthdr(Structure):
    _fields_ = [("ts", _Timeval), ("caplen", c_uint32), ("len", c_uint32)]


class _BpfProgram(Structure):
    _fields_ = [("bf_len", c_uint), ("bf_insns", c_void_p)]


class _PcapStat(Structure):
    _fields_ = [("ps_recv", c_uint), ("ps_drop", c_uint), ("ps_ifdrop", c_uint)]


_lib: ctypes.CDLL | None = None
_load_error: str = ""
_load_attempted = False


def candidate_paths(platform_name: str | None = None) -> list[str]:
    """按平台返回待尝试的 libpcap/wpcap 库路径或库名（便于测试与跨平台使用）。"""
    platform_name = platform_name or sys.platform
    paths: list[str] = []
    env = os.environ.get("WPCAP_PATH") or os.environ.get("PCAP_LIBRARY_PATH")
    if env:
        paths.append(env)
    if platform_name == "win32":
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        for root in {system_root, r"C:\Windows"}:
            paths.append(os.path.join(root, "System32", "Npcap", "wpcap.dll"))
            paths.append(os.path.join(root, "System32", "wpcap.dll"))
            paths.append(os.path.join(root, "SysWOW64", "Npcap", "wpcap.dll"))
            paths.append(os.path.join(root, "SysWOW64", "wpcap.dll"))
    elif platform_name == "darwin":
        paths.extend(
            [
                "/usr/lib/libpcap.dylib",
                "/opt/homebrew/lib/libpcap.dylib",
                "/usr/local/lib/libpcap.dylib",
                "/opt/local/lib/libpcap.dylib",
                "libpcap.dylib",
            ]
        )
    else:
        paths.extend(
            [
                "/usr/lib/x86_64-linux-gnu/libpcap.so.1",
                "/usr/lib/aarch64-linux-gnu/libpcap.so.1",
                "/usr/lib/libpcap.so.1",
                "/usr/lib/libpcap.so.0.8",
                "/usr/local/lib/libpcap.so",
                "libpcap.so.1",
                "libpcap.so.0.8",
                "libpcap.so",
            ]
        )
    seen: set[str] = set()
    unique: list[str] = []
    for path in paths:
        if path and path not in seen:
            seen.add(path)
            unique.append(path)
    return unique


def _candidate_paths() -> list[str]:
    return candidate_paths(sys.platform)


def _bind(lib: ctypes.CDLL) -> None:
    lib.pcap_create.argtypes = [c_char_p, c_char_p]
    lib.pcap_create.restype = c_void_p
    lib.pcap_set_snaplen.argtypes = [c_void_p, c_int]
    lib.pcap_set_snaplen.restype = c_int
    lib.pcap_set_promisc.argtypes = [c_void_p, c_int]
    lib.pcap_set_promisc.restype = c_int
    lib.pcap_set_timeout.argtypes = [c_void_p, c_int]
    lib.pcap_set_timeout.restype = c_int
    lib.pcap_set_buffer_size.argtypes = [c_void_p, c_int]
    lib.pcap_set_buffer_size.restype = c_int
    lib.pcap_activate.argtypes = [c_void_p]
    lib.pcap_activate.restype = c_int
    lib.pcap_close.argtypes = [c_void_p]
    lib.pcap_close.restype = None
    lib.pcap_datalink.argtypes = [c_void_p]
    lib.pcap_datalink.restype = c_int
    lib.pcap_geterr.argtypes = [c_void_p]
    lib.pcap_geterr.restype = c_char_p
    lib.pcap_compile.argtypes = [c_void_p, POINTER(_BpfProgram), c_char_p, c_int, c_uint32]
    lib.pcap_compile.restype = c_int
    lib.pcap_setfilter.argtypes = [c_void_p, POINTER(_BpfProgram)]
    lib.pcap_setfilter.restype = c_int
    lib.pcap_freecode.argtypes = [POINTER(_BpfProgram)]
    lib.pcap_freecode.restype = None
    lib.pcap_next_ex.argtypes = [c_void_p, POINTER(POINTER(_PcapPkthdr)), POINTER(POINTER(ctypes.c_ubyte))]
    lib.pcap_next_ex.restype = c_int
    lib.pcap_stats.argtypes = [c_void_p, POINTER(_PcapStat)]
    lib.pcap_stats.restype = c_int
    if hasattr(lib, "pcap_statustostr"):
        lib.pcap_statustostr.argtypes = [c_int]
        lib.pcap_statustostr.restype = c_char_p
    if hasattr(lib, "pcap_set_immediate_mode"):
        lib.pcap_set_immediate_mode.argtypes = [c_void_p, c_int]
        lib.pcap_set_immediate_mode.restype = c_int
    if hasattr(lib, "pcap_set_tstamp_precision"):
        lib.pcap_set_tstamp_precision.argtypes = [c_void_p, c_int]
        lib.pcap_set_tstamp_precision.restype = c_int
    if hasattr(lib, "pcap_open_live"):
        lib.pcap_open_live.argtypes = [c_char_p, c_int, c_int, c_int, c_char_p]
        lib.pcap_open_live.restype = c_void_p


def load_wpcap() -> ctypes.CDLL | None:
    """加载并绑定 libpcap/wpcap 库；失败返回 None（原因见 wpcap_load_error）。"""
    global _lib, _load_error, _load_attempted
    if _load_attempted:
        return _lib
    _load_attempted = True
    is_windows = sys.platform == "win32"
    errors: list[str] = []
    for path in _candidate_paths():
        if is_windows and not os.path.isfile(path):
            continue
        try:
            lib = ctypes.CDLL(path)
            _bind(lib)
            _lib = lib
            return lib
        except Exception as exc:
            errors.append(f"{path}: {exc}")
    if errors:
        _load_error = "；".join(errors)
    elif is_windows:
        _load_error = "未找到 wpcap.dll，请安装 Npcap。"
    else:
        _load_error = "未找到 libpcap（Linux 可安装 libpcap0.8，macOS 可安装 libpcap）。"
    return None


def wpcap_available() -> bool:
    return load_wpcap() is not None


def wpcap_load_error() -> str:
    if not _load_attempted:
        load_wpcap()
    return _load_error


def _error_text(lib: ctypes.CDLL, handle: int | None, code: int) -> str:
    if handle:
        try:
            msg = lib.pcap_geterr(handle)
            if msg:
                return msg.decode("utf-8", "replace")
        except Exception:
            pass
    if hasattr(lib, "pcap_statustostr"):
        try:
            text = lib.pcap_statustostr(code)
            if text:
                return text.decode("utf-8", "replace")
        except Exception:
            pass
    return f"错误码 {code}"


class NpcapHandle:
    """单个网卡的 Npcap 抓包句柄（非线程安全：读帧与取统计应在同一线程）。"""

    def __init__(
        self,
        device: str,
        bpf_filter: str = "",
        snaplen: int = 262144,
        promisc: bool = True,
        timeout_ms: int = 100,
        buffer_mb: int = 16,
    ) -> None:
        self.device = device
        self.bpf_filter = (bpf_filter or "").strip()
        self.snaplen = snaplen
        self.promisc = promisc
        self.timeout_ms = timeout_ms
        self.buffer_mb = buffer_mb
        self._lib: ctypes.CDLL | None = None
        self._handle: int | None = None
        self._nano = False
        self._last_stats: tuple[int, int, int] = (0, 0, 0)

    @property
    def linktype(self) -> int:
        if self._handle is None or self._lib is None:
            return 1
        return int(self._lib.pcap_datalink(self._handle))

    def open(self) -> None:
        lib = load_wpcap()
        if lib is None:
            raise NpcapError(wpcap_load_error())
        errbuf = ctypes.create_string_buffer(_PCAP_ERRBUF_SIZE)
        device_bytes = self.device.encode("utf-8")
        handle = None
        try:
            handle = lib.pcap_create(device_bytes, errbuf)
        except Exception as exc:  # pragma: no cover - 依赖具体驱动
            raise NpcapError(f"pcap_create 调用失败：{exc}") from exc
        if not handle:
            raise NpcapError(errbuf.value.decode("utf-8", "replace") or "无法创建抓包句柄")

        try:
            lib.pcap_set_snaplen(handle, self.snaplen)
            lib.pcap_set_promisc(handle, 1 if self.promisc else 0)
            lib.pcap_set_timeout(handle, self.timeout_ms)
            if hasattr(lib, "pcap_set_immediate_mode"):
                lib.pcap_set_immediate_mode(handle, 1)
            if self.buffer_mb > 0:
                lib.pcap_set_buffer_size(handle, self.buffer_mb * 1024 * 1024)
            if hasattr(lib, "pcap_set_tstamp_precision"):
                if lib.pcap_set_tstamp_precision(handle, _PCAP_TSTAMP_PRECISION_NANO) == 0:
                    self._nano = True
            rc = lib.pcap_activate(handle)
            if rc < 0:
                raise NpcapError(_error_text(lib, handle, rc))
        except Exception:
            lib.pcap_close(handle)
            raise

        self._lib = lib
        self._handle = handle
        if self.bpf_filter:
            program = _BpfProgram()
            rc = lib.pcap_compile(handle, byref(program), self.bpf_filter.encode("utf-8"), 1, 0xFFFFFFFF)
            if rc < 0:
                message = _error_text(lib, handle, rc)
                self.close()
                raise NpcapError(f"BPF 过滤表达式无效：{message}")
            try:
                rc = lib.pcap_setfilter(handle, byref(program))
            finally:
                lib.pcap_freecode(byref(program))
            if rc < 0:
                message = _error_text(lib, handle, rc)
                self.close()
                raise NpcapError(f"无法应用 BPF 过滤：{message}")

    def read_packet(self) -> tuple[float, bytes, int] | None:
        """读取下一帧；超时返回 None。返回 (时间戳, 字节, 原始线长)。"""
        if self._handle is None or self._lib is None:
            raise NpcapError("句柄未打开")
        header_ptr = POINTER(_PcapPkthdr)()
        data_ptr = POINTER(ctypes.c_ubyte)()
        rc = self._lib.pcap_next_ex(self._handle, byref(header_ptr), byref(data_ptr))
        if rc == 1:
            header = header_ptr.contents
            data = string_at(data_ptr, header.caplen) if header.caplen else b""
            frac = header.ts.tv_usec
            timestamp = float(header.ts.tv_sec) + (frac / 1_000_000_000.0 if self._nano else frac / 1_000_000.0)
            return timestamp, data, int(header.len)
        if rc == 0:
            return None
        if rc == -2:
            raise NpcapError("抓包句柄已到文件末尾")
        if rc == -1:
            raise NpcapError(_error_text(self._lib, self._handle, rc))
        raise NpcapError(f"pcap_next_ex 返回未知状态 {rc}")

    def refresh_stats(self) -> tuple[int, int, int]:
        """读取并缓存 (接收, 驱动丢包, 网卡丢包)。"""
        if self._handle is None or self._lib is None:
            return self._last_stats
        stat = _PcapStat()
        if self._lib.pcap_stats(self._handle, byref(stat)) == 0:
            self._last_stats = (int(stat.ps_recv), int(stat.ps_drop), int(stat.ps_ifdrop))
        return self._last_stats

    @property
    def last_stats(self) -> tuple[int, int, int]:
        return self._last_stats

    def close(self) -> None:
        if self._handle is not None and self._lib is not None:
            try:
                self._lib.pcap_close(self._handle)
            except Exception:
                pass
        self._handle = None


# 跨平台通用别名
PcapHandle = NpcapHandle
