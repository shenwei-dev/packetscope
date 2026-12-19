"""远程抓包：通过子进程管道读取远端 tcpdump / dumpcap 输出的 pcap/pcapng 流。

典型用法（需要本机与远端已配置 SSH 免密或手动交互；Windows 10+ 自带 OpenSSH 客户端）：
    ssh user@host "tcpdump -U -i eth0 -w - tcp port 443"
    ssh user@host "dumpcap -P -i eth0 -w -"
"""
from __future__ import annotations

import subprocess
import threading
from typing import Iterator, List, Optional

from .pcap_io import RawPacket, iter_packets_stream

__all__ = ["RemoteCaptureError", "iter_remote_packets", "COMMAND_EXAMPLES"]

COMMAND_EXAMPLES = {
    "tcpdump": 'ssh user@host "tcpdump -U -i eth0 -w - tcp port 443"',
    "dumpcap": 'ssh user@host "dumpcap -P -i eth0 -w -"',
}


class RemoteCaptureError(RuntimeError):
    pass


def iter_remote_packets(
    command: str,
    stderr_sink: Optional[List[str]] = None,
    timeout: Optional[float] = None,
) -> Iterator[RawPacket]:
    """执行命令并从其标准输出流式解析数据包。

    - command 由 shell 执行（支持管道/引号，便于组合 ssh 命令）；
    - stderr 在后台线程收集，避免远端日志阻塞管道；
    - 调用方提前 break/close 时会终止子进程。
    """
    if not command or not command.strip():
        raise RemoteCaptureError("远程命令不能为空")
    proc = subprocess.Popen(
        command,
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    errors: List[str] = []

    def drain_stderr() -> None:
        assert proc.stderr is not None
        try:
            while True:
                chunk = proc.stderr.read(4096)
                if not chunk:
                    break
                text = chunk.decode("utf-8", "replace")
                errors.append(text)
                if stderr_sink is not None:
                    stderr_sink.append(text)
        except Exception:
            pass

    thread = threading.Thread(target=drain_stderr, daemon=True, name="packetscope-remote-stderr")
    thread.start()
    try:
        assert proc.stdout is not None
        yield from iter_packets_stream(proc.stdout)
    except ValueError:
        # 命令失败或没有输出有效抓包数据：由调用方结合 stderr 判断
        pass
    finally:
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        elif timeout is not None:
            try:
                proc.wait(timeout=timeout)
            except Exception:
                pass
        thread.join(timeout=1.5)
