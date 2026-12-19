"""P3 功能测试：自定义列、环形文件轮转、自动保存恢复、跨平台库路径、MQTT 解析。"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import Ether, IP, Raw, TCP

from app.autosave import SessionAutosave, default_state_dir
from app.capture import CaptureEngine, build_record, capture_readiness, is_admin
from app.columns import (
    ColumnSpec,
    column_value,
    columns_from_data,
    columns_to_data,
    default_columns,
    format_field_value,
    load_columns,
    save_columns,
)
from app.dissect import parse_packet
from app.display_filter import compile_filter
from app.npcap import NpcapHandle, PcapHandle, candidate_paths
from app.pcap_io import iter_packets
from app.ringfile import RingFileWriter


class ColumnTests(unittest.TestCase):
    def test_default_columns_and_field_values(self) -> None:
        columns = default_columns()
        self.assertEqual([col.field for col in columns], ["number", "time", "source", "destination", "protocol", "length", "info"])
        self.assertEqual(format_field_value(["a", "b"]), "a, b")
        self.assertEqual(format_field_value(None), "")
        self.assertEqual(format_field_value(1.5), "1.5")
        self.assertEqual(format_field_value(True), "1")

        engine = CaptureEngine()
        engine.generate_demo(8)
        record = next(rec for rec in engine.records if rec.fields.get("http.request") == 1)
        self.assertEqual(column_value(record, "number"), str(record.number))
        self.assertEqual(column_value(record, "protocol"), "HTTP")
        self.assertEqual(column_value(record, "time", "12:00:00.000"), "12:00:00.000")
        self.assertEqual(column_value(record, "http.host"), "example.com")
        self.assertEqual(column_value(record, "tcp.flags.psh"), "1")
        self.assertEqual(column_value(record, "missing.field"), "")

    def test_save_load_roundtrip_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "columns.json")
            custom = [
                ColumnSpec("#", "number", 60, True),
                ColumnSpec("TTL", "ip.ttl", 80, True),
                ColumnSpec("Host", "http.host", 200, True),
                ColumnSpec("隐藏列", "ip.dst", 120, False),
            ]
            saved_path = save_columns(custom, path)
            self.assertEqual(saved_path, path)
            loaded = load_columns(path)
            expected = [(c.title, c.field, c.width, c.visible) for c in custom]
            self.assertEqual([(c.title, c.field, c.width, c.visible) for c in loaded], expected)
            # 宽度越界与非法数据兜底
            data = {"columns": [{"title": "A", "field": "ip.ttl", "width": 5, "visible": True}, {"title": "", "field": "", "width": "x"}]}
            normalized = columns_from_data(data)
            self.assertEqual(len(normalized), 1)
            self.assertEqual(normalized[0].width, 30)
            # 全部隐藏时回退默认列
            hidden = {"columns": [{"title": "#", "field": "number", "width": 60, "visible": False}]}
            self.assertEqual(len(columns_from_data(hidden)), 7)
            # 文件不存在 / 损坏时返回默认列
            missing = load_columns(os.path.join(folder, "nope.json"))
            self.assertEqual(len(missing), 7)
            broken = os.path.join(folder, "broken.json")
            with open(broken, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            self.assertEqual(len(load_columns(broken)), 7)
            self.assertEqual(columns_to_data(custom)["version"], 1)


class RingFileTests(unittest.TestCase):
    def test_rotation_and_max_files(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            with RingFileWriter(folder, max_size_bytes=400, max_files=3) as writer:
                for index in range(20):
                    writer.write(1700000000.0 + index * 0.1, b"x" * 120, linktype=1)
                self.assertEqual(writer.total_packets, 20)
                self.assertEqual(len(writer.files), 3)
            names = sorted(os.listdir(folder))
            self.assertEqual(len(names), 3)
            # 文件名按序号递增且保留的是最新的 3 个
            self.assertTrue(names[-1].endswith("_00020.pcapng") or int(names[-1].split("_")[1].split(".")[0]) > 3)
            total = sum(1 for path in writer.files for _packet in iter_packets(path))
            self.assertGreater(total, 0)
            self.assertLessEqual(total, 20)
            # 所有保留文件均可正常解析为 pcapng
            for path in writer.files:
                self.assertTrue(os.path.isfile(path))

    def test_single_ring_file_overwrites(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            with RingFileWriter(folder, max_size_bytes=300, max_files=1) as writer:
                for index in range(10):
                    writer.write(1700000000.0 + index, b"y" * 100)
            files = [os.path.join(folder, name) for name in os.listdir(folder)]
            self.assertEqual(len(files), 1)
            packets = list(iter_packets(files[0]))
            self.assertGreater(len(packets), 0)

    def test_ring_validation(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                RingFileWriter(folder, max_files=0)


class AutosaveTests(unittest.TestCase):
    def test_snapshot_and_recover(self) -> None:
        engine = CaptureEngine()
        engine.generate_demo(12)
        with tempfile.TemporaryDirectory() as folder:
            autosave = SessionAutosave(folder)
            self.assertFalse(autosave.exists())
            self.assertFalse(autosave.snapshot([]))
            self.assertTrue(autosave.snapshot(engine.records))
            self.assertTrue(autosave.exists())
            self.assertGreater(autosave.size(), 0)
            self.assertFalse(os.path.exists(autosave.path + ".tmp"))

            restored = CaptureEngine()
            records, error = restored.open_pcap(autosave.path)
            self.assertEqual(error, "")
            self.assertEqual(len(records), 12)
            self.assertEqual(records[0].raw, engine.records[0].raw)
            self.assertEqual(len(restored.conversations()), len(engine.conversations()))

            # 再次快照覆盖并原子替换
            self.assertTrue(autosave.snapshot(engine.records[:5]))
            restored2 = CaptureEngine()
            records2, _ = restored2.open_pcap(autosave.path)
            self.assertEqual(len(records2), 5)

            autosave.clear()
            self.assertFalse(autosave.exists())

    def test_state_dir_env_override(self) -> None:
        old = os.environ.get("PACKETSCOPE_STATE_DIR")
        try:
            os.environ["PACKETSCOPE_STATE_DIR"] = r"C:\tmp\custom_state"
            self.assertEqual(default_state_dir(), r"C:\tmp\custom_state")
        finally:
            if old is None:
                os.environ.pop("PACKETSCOPE_STATE_DIR", None)
            else:
                os.environ["PACKETSCOPE_STATE_DIR"] = old


class PlatformLibraryTests(unittest.TestCase):
    def test_candidate_paths_per_platform(self) -> None:
        linux = candidate_paths("linux")
        self.assertIn("libpcap.so.1", linux)
        self.assertTrue(any("libpcap.so" in path for path in linux))
        darwin = candidate_paths("darwin")
        self.assertTrue(any("libpcap" in path for path in darwin))
        windows = candidate_paths("win32")
        self.assertTrue(any(path.lower().endswith("wpcap.dll") for path in windows))
        self.assertIs(PcapHandle, NpcapHandle)

    def test_readiness_and_permissions_shape(self) -> None:
        ready, problems = capture_readiness()
        self.assertIsInstance(ready, bool)
        self.assertIsInstance(problems, list)
        self.assertIsInstance(is_admin(), bool)


def _mqtt_remaining(length: int) -> bytes:
    out = bytearray()
    while True:
        digit = length % 128
        length //= 128
        if length > 0:
            digit |= 0x80
        out.append(digit)
        if length == 0:
            return bytes(out)


def _mqtt_connect(client_id: str) -> bytes:
    body = b"\x00\x04MQTT\x04\x02\x00\x3c" + len(client_id).to_bytes(2, "big") + client_id.encode()
    return b"\x10" + _mqtt_remaining(len(body)) + body


def _mqtt_publish(topic: str, payload: bytes, qos: int = 1) -> bytes:
    topic_b = topic.encode()
    body = len(topic_b).to_bytes(2, "big") + topic_b
    if qos > 0:
        body += b"\x00\x01"
    body += payload
    first = 0x30 | ((qos & 3) << 1)
    return bytes([first]) + _mqtt_remaining(len(body)) + body


class MqttTests(unittest.TestCase):
    def _frame(self, payload: bytes, sport: int = 50000, dport: int = 1883) -> bytes:
        return bytes(Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=sport, dport=dport, flags="PA") / Raw(load=payload))

    def test_connect_publish_subscribe_and_connack(self) -> None:
        parsed_connect = parse_packet(self._frame(_mqtt_connect("client-1")))
        self.assertEqual(parsed_connect.protocol, "MQTT")
        self.assertIn("CONNECT", parsed_connect.info)
        self.assertEqual(parsed_connect.fields["mqtt.type"], 1)
        self.assertEqual(parsed_connect.fields["mqtt.clientid"], "client-1")
        self.assertEqual(parsed_connect.layers[-1], "MQTT")

        parsed_pub = parse_packet(self._frame(_mqtt_publish("sensors/temp", b"23.5", qos=1)))
        self.assertEqual(parsed_pub.protocol, "MQTT")
        self.assertEqual(parsed_pub.fields["mqtt.type"], 3)
        self.assertEqual(parsed_pub.fields["mqtt.topic"], "sensors/temp")
        self.assertEqual(parsed_pub.fields["mqtt.qos"], 1)
        self.assertEqual(parsed_pub.fields["mqtt.msg_len"], 4)
        self.assertIn("PUBLISH topic=sensors/temp", parsed_pub.info)
        self.assertTrue(compile_filter('mqtt.type == 3 && mqtt.topic == "sensors/temp"').matches(parsed_pub.fields, parsed_pub.layers))
        self.assertTrue(compile_filter("mqtt").matches(parsed_pub.fields, parsed_pub.layers))

        sub_body = b"\x00\x07" + b"\x00\x09sensors/#" + b"\x00"
        subscribe = b"\x82" + _mqtt_remaining(len(sub_body)) + sub_body
        parsed_sub = parse_packet(self._frame(subscribe, sport=50001, dport=1883))
        self.assertEqual(parsed_sub.protocol, "MQTT")
        self.assertIn("SUBSCRIBE topics=sensors/#", parsed_sub.info)
        self.assertEqual(parsed_sub.fields["mqtt.topic"], ["sensors/#"])

        # CONNACK 非零返回码产生专家警告
        connack = b"\x20\x02\x00\x05"
        parsed_connack = parse_packet(self._frame(connack, sport=1883, dport=50000))
        self.assertEqual(parsed_connack.protocol, "MQTT")
        self.assertEqual(parsed_connack.fields["mqtt.return_code"], 5)
        self.assertTrue(any("MQTT" in e.message for e in parsed_connack.expert))

        ping = parse_packet(self._frame(b"\xc0\x00", sport=50001, dport=1883))
        self.assertEqual(ping.protocol, "MQTT")
        self.assertEqual(ping.info, "PINGREQ")

    def test_mqtt_truncated_and_non_1883_fallback(self) -> None:
        truncated = _mqtt_publish("a/b", b"0123456789")[:-4]
        parsed = parse_packet(self._frame(truncated))
        self.assertEqual(parsed.protocol, "TCP")
        # 非 1883 端口不按 MQTT 解析
        parsed_other = parse_packet(self._frame(_mqtt_connect("x"), sport=40000, dport=9999))
        self.assertEqual(parsed_other.protocol, "TCP")


if __name__ == "__main__":
    unittest.main()
