"""PacketScope PySide6 版本应用入口。"""
from __future__ import annotations

import os
import sys

from PySide6.QtWidgets import QApplication

from ui.pyside_window import MainWindow


def _self_test() -> int:
    """打包后自检：验证插件、演示数据、DuckDB、pcapng 读写与加密依赖。"""
    import tempfile

    from scapy.all import Ether, IP, Raw, TCP

    from app import tls_decrypt
    from app.analytics import AnalyticsStore
    from app.capture import CaptureEngine
    from app.dissect import parse_packet
    from app.display_filter import compile_filter

    request = b"*3\r\n$3\r\nSET\r\n$4\r\nname\r\n$5\r\nalice\r\n"
    frame = bytes(
        Ether()
        / IP(src="10.0.0.2", dst="10.0.0.1")
        / TCP(sport=55555, dport=6379, flags="PA")
        / Raw(load=request)
    )
    parsed = parse_packet(frame)
    assert parsed.protocol == "Redis", parsed.protocol
    assert compile_filter("redis.command == SET").matches(parsed.fields, parsed.layers)

    engine = CaptureEngine()
    engine.generate_demo(16)
    assert len(engine.records) == 16
    store = AnalyticsStore()
    store.ingest(engine.records)
    _, rows = store.query("SELECT COUNT(*) FROM http_messages")
    assert rows[0][0] > 0
    store.close()
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "self_test.pcapng")
        saved, error = engine.save_pcap(path)
        assert saved, error
        reloaded = CaptureEngine()
        records, error = reloaded.open_pcap(path)
        assert error == "" and len(records) == 16
    assert tls_decrypt._CRYPTO_OK, "cryptography 不可用"
    print("SELF-TEST OK")
    return 0


def main() -> None:
    if "--self-test" in sys.argv:
        raise SystemExit(_self_test())
    app = QApplication(sys.argv)
    app.setApplicationName("PacketScope")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
