"""抓包引擎单元测试。"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import Ether, IP, Raw, TCP

from app.capture import (
    CaptureEngine,
    build_packet_record,
    capture_readiness,
    format_hexdump,
    load_file_records,
)
from app.flows import FlowTracker


class CaptureEngineTests(unittest.TestCase):
    def test_build_packet_record(self) -> None:
        packet = (
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="192.168.1.10", dst="93.184.216.34")
            / TCP(sport=50000, dport=80, flags="S")
            / Raw(load=b"GET / HTTP/1.1\r\n\r\n")
        )
        record = build_packet_record(packet, 7)
        self.assertEqual(record.number, 7)
        self.assertEqual(record.source, "192.168.1.10")
        self.assertEqual(record.destination, "93.184.216.34")
        self.assertEqual(record.protocol, "HTTP")
        self.assertIn("TCP", record.layers)
        self.assertIn("GET", record.hexdump)

    def test_format_hexdump(self) -> None:
        text = format_hexdump(bytes(range(21)))
        self.assertIn("00000000", text)
        self.assertIn("00000010", text)
        self.assertIn("13 14", text)

    def test_pcap_roundtrip(self) -> None:
        engine = CaptureEngine()
        engine.generate_demo(5)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "roundtrip.pcap")
            saved, error = engine.save_pcap(path)
            self.assertTrue(saved, error)
            engine.clear()
            records, error = engine.open_pcap(path)
            self.assertEqual(error, "")
            self.assertEqual(len(records), 5)
            self.assertEqual(engine.get_stats()["total"], 5)

    def test_readiness_shape(self) -> None:
        ready, problems = capture_readiness()
        self.assertIsInstance(ready, bool)
        self.assertIsInstance(problems, list)

    def test_pcapng_roundtrip_all_records_preserved(self) -> None:
        engine = CaptureEngine()
        engine.generate_demo(24)
        self.assertEqual(len(engine.records), 24)
        self.assertGreater(len(engine.tracker.flows), 0)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "session.pcapng")
            saved, error = engine.save_pcap(path)
            self.assertTrue(saved, error)
            other = CaptureEngine()
            records, error = other.open_pcap(path)
            self.assertEqual(error, "")
            self.assertEqual(len(records), 24)
            self.assertEqual(other.get_stats()["total"], 24)
            self.assertEqual(len(other.conversations()), len(engine.conversations()))
            self.assertEqual(records[0].raw, engine.records[0].raw)
            self.assertTrue(any("tcp.stream" in r.fields for r in records))

    def test_load_file_records_streaming_batches(self) -> None:
        engine = CaptureEngine()
        engine.generate_demo(12)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "stream.pcapng")
            saved, error = engine.save_pcap(path)
            self.assertTrue(saved, error)
            batches = []
            progress = []
            tracker = FlowTracker()
            count = load_file_records(
                path,
                tracker=tracker,
                on_batch=batches.append,
                on_progress=lambda position, size: progress.append((position, size)),
                batch_size=5,
            )
            self.assertEqual(count, 12)
            self.assertEqual([len(batch) for batch in batches], [5, 5, 2])
            self.assertTrue(progress)
            self.assertEqual(progress[-1][0], progress[-1][1])
            self.assertEqual(sum(len(batch) for batch in batches), 12)
            self.assertTrue(all(record.number in range(1, 13) for batch in batches for record in batch))
            # 取消后不再继续派发批次
            cancelled_batches = []
            count2 = load_file_records(
                path,
                on_batch=cancelled_batches.append,
                is_cancelled=lambda: True,
                batch_size=5,
            )
            self.assertEqual(count2, 0)
            self.assertEqual(cancelled_batches, [])


if __name__ == "__main__":
    unittest.main()
