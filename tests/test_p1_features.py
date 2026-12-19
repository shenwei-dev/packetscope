"""P1 功能测试：HTTP 对象导出、搜索、统计、触发规则与 CLI。"""
from __future__ import annotations

import contextlib
import gzip
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import Ether, IP, Raw, TCP

from app.capture import CaptureEngine, build_record
from app.cli import main as cli_main
from app.display_filter import compile_filter
from app.export_objects import extract_http_objects, save_http_objects
from app.flows import FlowTracker
from app.pcap_io import PcapWriter
from app.rules import TriggerWindow
from app.search import build_matcher, search_records
from app.stats import length_distribution, protocol_hierarchy, throughput_series, top_talkers


def _tcp_raw(src: str, dst: str, sport: int, dport: int, seq: int, flags: str, payload: bytes = b"", ack: int = 0) -> bytes:
    packet = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
    if payload:
        packet = packet / Raw(load=payload)
    return bytes(packet)


def _http_exchange_frames() -> list[bytes]:
    request = b"GET /hello.txt HTTP/1.1\r\nHost: example.com\r\nUser-Agent: tester\r\n\r\n"
    body = gzip.compress(b"hello object")
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Encoding: gzip\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode()
        + body
    )
    return [
        _tcp_raw("10.0.0.2", "10.0.0.1", 40000, 80, 1000, "S"),
        _tcp_raw("10.0.0.2", "10.0.0.1", 40000, 80, 1001, "PA", request),
        _tcp_raw("10.0.0.1", "10.0.0.2", 80, 40000, 5000, "SA", ack=1001 + len(request)),
        _tcp_raw("10.0.0.1", "10.0.0.2", 80, 40000, 5001, "PA", response, ack=1001 + len(request)),
    ]


class ExportObjectsTests(unittest.TestCase):
    def test_extract_and_save_http_objects(self) -> None:
        tracker = FlowTracker()
        for index, raw in enumerate(_http_exchange_frames(), start=1):
            build_record(raw, index, 100.0 + index * 0.1, tracker=tracker)
        objects = extract_http_objects(tracker.flows.values())
        self.assertEqual(len(objects), 1)
        obj = objects[0]
        self.assertEqual(obj.host, "example.com")
        self.assertEqual(obj.uri, "/hello.txt")
        self.assertEqual(obj.content_type, "text/plain")
        self.assertEqual(obj.body, b"hello object")
        self.assertEqual(obj.status_code, 200)
        self.assertTrue(obj.filename.endswith("hello.txt"))
        self.assertEqual(obj.filename, "stream0_1_hello.txt")

        with tempfile.TemporaryDirectory() as folder:
            saved = save_http_objects(objects, folder)
            self.assertEqual(len(saved), 1)
            with open(saved[0], "rb") as fh:
                self.assertEqual(fh.read(), b"hello object")
            # 同名文件自动去重
            saved2 = save_http_objects(objects, folder)
            self.assertNotEqual(saved[0], saved2[0])
            self.assertTrue(os.path.isfile(saved2[0]))

    def test_no_objects_for_empty_flow(self) -> None:
        self.assertEqual(extract_http_objects([]), [])


class SearchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = CaptureEngine()
        self.engine.generate_demo(20)

    def test_string_hex_regex_search(self) -> None:
        records = self.engine.records
        hits_text = search_records(records, "GET /index.html", "字符串")
        self.assertTrue(hits_text)
        rec = records[hits_text[0]]
        self.assertEqual(rec.protocol, "HTTP")

        hits_hex = search_records(records, "47 45 54 20 2f 69", "十六进制")
        self.assertEqual(hits_hex, hits_text)

        hits_regex = search_records(records, r"GET /index", "正则")
        self.assertEqual(hits_regex, hits_text)
        self.assertTrue(search_records(records, r"^HTTP/1\.1 200", "正则"))

    def test_search_errors(self) -> None:
        with self.assertRaises(ValueError):
            build_matcher("", "字符串")
        with self.assertRaises(ValueError):
            build_matcher("abc", "十六进制")
        with self.assertRaises(ValueError):
            build_matcher("zz", "十六进制")
        with self.assertRaises(ValueError):
            build_matcher("[", "正则")
        matcher = build_matcher("example", "字符串")
        self.assertTrue(any(matcher(record) for record in self.engine.records))


class StatsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = CaptureEngine()
        self.engine.generate_demo(24)
        self.records = self.engine.records

    def test_protocol_hierarchy(self) -> None:
        rows = protocol_hierarchy(self.records)
        self.assertEqual(sum(row["packets"] for row in rows), len(self.records))
        self.assertAlmostEqual(sum(row["packet_percent"] for row in rows), 100.0, places=5)
        self.assertTrue(any("HTTP" in row["path"] for row in rows))
        self.assertEqual(rows[0]["packets"], max(row["packets"] for row in rows))

    def test_top_talkers(self) -> None:
        rows = top_talkers(self.records, limit=5)
        self.assertLessEqual(len(rows), 5)
        addresses = {row["address"] for row in rows}
        self.assertIn("8.8.8.8", addresses)
        bytes_list = [row["bytes"] for row in rows]
        self.assertEqual(bytes_list, sorted(bytes_list, reverse=True))
        row = next(row for row in rows if row["address"] == "8.8.8.8")
        self.assertEqual(row["packets"], row["tx_packets"] + row["rx_packets"])

    def test_length_distribution_and_throughput(self) -> None:
        distribution = length_distribution(self.records, bucket_size=128)
        self.assertEqual(sum(count for _label, count in distribution), len(self.records))
        self.assertTrue(all("-" in label for label, _count in distribution))
        series = throughput_series(self.records, interval=0.05)
        self.assertEqual(sum(item["packets"] for item in series), len(self.records))
        self.assertEqual([item["bucket"] for item in series], sorted(item["bucket"] for item in series))
        self.assertEqual(throughput_series([], 1.0), [])


class TriggerRuleTests(unittest.TestCase):
    def _records(self) -> list:
        frames = _http_exchange_frames()
        records = []
        for index, raw in enumerate(frames):
            records.append(build_record(raw, index + 1, 0.0 + index, tracker=None))
        return records

    def test_pre_and_post_window(self) -> None:
        compiled = compile_filter("http.request")
        window = TriggerWindow(compiled, pre_seconds=1.0, post_seconds=1.5, max_triggers=1)
        records = self._records()  # ts: 0 SYN, 1 GET(HTTP), 2 SYN-ACK, 3 HTTP 200
        results = []
        for record in records:
            results.append(window.feed(record))
        # 第 4 条（ts=3）超出 post 截止时间 2.5，窗口结束并提示可停止
        self.assertEqual(results, [False, False, False, True])
        window.finish()
        events = window.events
        self.assertEqual(len(events), 1)
        self.assertIn("GET /hello.txt", events[0].trigger_info)
        kept_numbers = [record.number for record in events[0].records]
        # 触发 ts=1，pre=1 保留 ts>=0 的记录；post=1.5 保留到 ts<=2.5（记录 3 在 ts=3 被排除）
        self.assertEqual(kept_numbers, [1, 2, 3])

    def test_done_after_post_elapsed_and_no_match(self) -> None:
        compiled = compile_filter("http.request")
        window = TriggerWindow(compiled, pre_seconds=0.0, post_seconds=0.5, max_triggers=1)
        records = self._records()
        self.assertFalse(window.feed(records[0]))
        self.assertFalse(window.feed(records[1]))
        # ts=2 超出 deadline(1.5) => 窗口结束并返回 True
        self.assertTrue(window.feed(records[2]))
        self.assertTrue(window.done)
        self.assertEqual(len(window.events), 1)
        self.assertEqual([record.number for record in window.events[0].records], [2])

        no_match = TriggerWindow(compile_filter("dns.qname contains nothing"), pre_seconds=1, post_seconds=1)
        for record in records:
            self.assertFalse(no_match.feed(record))
        self.assertEqual(no_match.finish(), [])
        self.assertFalse(no_match.triggered)


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tempdir = tempfile.TemporaryDirectory()
        cls.folder = cls.tempdir.name
        cls.pcapng = os.path.join(cls.folder, "http.pcapng")
        with PcapWriter(cls.pcapng) as writer:
            for index, raw in enumerate(_http_exchange_frames()):
                writer.write(1700000000.0 + index * 0.1, raw, linktype=1)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tempdir.cleanup()

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_read_json_filter_and_output(self) -> None:
        out_file = os.path.join(self.folder, "filtered.json")
        code, stdout, stderr = self._run(
            ["read", self.pcapng, "--filter", "http.request", "--format", "json", "--output", out_file]
        )
        self.assertEqual(code, 0, stderr)
        with open(out_file, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["protocol"], "HTTP")
        self.assertEqual(data[0]["info"], "GET /hello.txt HTTP/1.1")
        self.assertEqual(data[0]["number"], 2)

    def test_read_csv_stats_and_http_objects(self) -> None:
        csv_file = os.path.join(self.folder, "all.csv")
        objects_dir = os.path.join(self.folder, "objects")
        code, stdout, stderr = self._run(
            ["read", self.pcapng, "--format", "csv", "--output", csv_file, "--stats", "--http-objects", objects_dir]
        )
        self.assertEqual(code, 0, stderr)
        with open(csv_file, "r", encoding="utf-8") as fh:
            lines = fh.read().strip().splitlines()
        self.assertEqual(len(lines), 5)  # 表头 + 4 条记录
        self.assertIn("统计摘要", stdout)
        self.assertIn("HTTP", stdout)
        files = os.listdir(objects_dir)
        self.assertEqual(len(files), 1)
        with open(os.path.join(objects_dir, files[0]), "rb") as fh:
            self.assertEqual(fh.read(), b"hello object")

    def test_read_follow_and_duckdb(self) -> None:
        db_file = os.path.join(self.folder, "analysis.duckdb")
        code, stdout, stderr = self._run(["read", self.pcapng, "--follow", "0", "--duckdb", db_file])
        self.assertEqual(code, 0, stderr)
        self.assertIn("GET /hello.txt HTTP/1.1", stdout)
        self.assertIn("HTTP/1.1 200 OK", stdout)
        self.assertTrue(os.path.isfile(db_file))
        import duckdb

        conn = duckdb.connect(db_file, read_only=True)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0], 4)
            rows = conn.execute("SELECT method, host, uri FROM http_messages WHERE is_request = 1").fetchall()
            self.assertEqual(rows, [("GET", "example.com", "/hello.txt")])
        finally:
            conn.close()

    def test_convert_and_error_paths(self) -> None:
        converted = os.path.join(self.folder, "converted.pcap")
        code, stdout, stderr = self._run(["convert", self.pcapng, converted, "--filter", "http.response"])
        self.assertEqual(code, 0, stderr)
        code, stdout, stderr = self._run(["read", converted, "--format", "json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["protocol"], "HTTP")

        code, _out, err = self._run(["read", self.pcapng, "--filter", "unknown.field == 1"])
        self.assertEqual(code, 1)
        self.assertIn("语法错误", err)
        code, _out, err = self._run(["read", os.path.join(self.folder, "missing.pcap")])
        self.assertEqual(code, 1)
        code, stdout, _err = self._run(["capture", "--list"])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
