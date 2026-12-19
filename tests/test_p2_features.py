"""P2 功能测试：插件、名称解析、HAR/curl、脱敏与审计、着色规则、远程抓包。"""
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

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP

from app.audit import AuditLog
from app.capture import CaptureEngine, build_record
from app.cli import main as cli_main
from app.coloring import ColoringEngine, ColoringRule
from app.dissect import parse_packet
from app.display_filter import compile_filter
from app.flows import FlowTracker
from app.http_export import build_curl_commands, build_har, flow_to_curl, save_har
from app.nameres import NameResolver, mac_vendor, service_name
from app.pcap_io import PcapWriter
from app.plugins import get_registry, reload_plugins
from app.privacy import redact_body, redact_headers, redact_text, redact_url


def _tcp_raw(src, dst, sport, dport, seq, flags, payload=b"", ack=0):
    packet = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
    if payload:
        packet = packet / Raw(load=payload)
    return bytes(packet)


def _sensitive_http_frames():
    request = (
        b"GET /hello.txt?token=abc123 HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Authorization: Bearer secret-token\r\n"
        b"Cookie: sid=xyz\r\n"
        b"User-Agent: tester\r\n\r\n"
    )
    body = gzip.compress(b'{"user":"alice","password":"pw123"}')
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Set-Cookie: session=secretcookie\r\n"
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


def _http_flow(frames):
    tracker = FlowTracker()
    for index, raw in enumerate(frames, start=1):
        build_record(raw, index, 1700000000.0 + index * 0.2, tracker=tracker)
    return next(iter(tracker.flows.values()))


class PluginTests(unittest.TestCase):
    def tearDown(self) -> None:
        reload_plugins()

    def test_redis_plugin_request_and_reply(self) -> None:
        reload_plugins()
        registry = get_registry()
        self.assertIn("Redis", registry.names())
        self.assertEqual(registry.errors, {})

        request = b"*3\r\n$3\r\nSET\r\n$4\r\nname\r\n$5\r\nalice\r\n"
        frame = bytes(
            Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=55555, dport=6379, flags="PA") / Raw(load=request)
        )
        parsed = parse_packet(frame)
        self.assertEqual(parsed.protocol, "Redis")
        self.assertEqual(parsed.info, "SET name alice")
        self.assertEqual(parsed.fields["redis.command"], "SET")
        self.assertEqual(parsed.fields["redis.key"], "name")
        self.assertIn("Redis", parsed.layers)
        self.assertEqual(parsed.tree[-1].name, "Redis (plugin)")
        child_names = [child.name for child in parsed.tree[-1].children]
        self.assertEqual(child_names, ["Command", "Argument 1", "Argument 2"])
        # 插件节点偏移指向原始字节
        command_node = parsed.tree[-1].children[0]
        self.assertEqual(frame[command_node.offset:command_node.offset + command_node.length], b"SET")
        # 插件字段可注册为显示过滤器字段与协议简写
        compiled = compile_filter('redis.command == SET && redis.key == name')
        self.assertTrue(compiled.matches(parsed.fields, parsed.layers))
        self.assertTrue(compile_filter("redis").matches(parsed.fields, parsed.layers))

        reply = bytes(
            Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=6379, dport=55555, flags="PA") / Raw(load=b"+OK\r\n")
        )
        parsed_reply = parse_packet(reply)
        self.assertEqual(parsed_reply.protocol, "Redis")
        self.assertEqual(parsed_reply.fields["redis.reply_type"], "simple_string")
        self.assertEqual(parsed_reply.info, "Simple reply: OK")

        error_reply = bytes(
            Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=6379, dport=55555, flags="PA") / Raw(load=b"-ERR unknown\r\n")
        )
        parsed_error = parse_packet(error_reply)
        self.assertTrue(any("Redis" in item.message for item in parsed_error.expert))

        plain = bytes(
            Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=9999, flags="PA") / Raw(load=b"hello world")
        )
        self.assertEqual(parse_packet(plain).protocol, "TCP")

    def test_plugin_loader_isolates_broken_plugin(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "broken.py"), "w", encoding="utf-8") as fh:
                fh.write("raise RuntimeError('boom')\n")
            with open(os.path.join(folder, "custom.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "from app.plugins import PluginResult\n"
                    "NAME = 'CustomProto'\n"
                    "FIELDS = {'custom.value': 'str'}\n"
                    "def analyze(payload, context):\n"
                    "    if payload.startswith(b'CUST:'):\n"
                    "        value = payload[5:].decode('ascii', 'replace')\n"
                    "        return PluginResult(protocol='CustomProto', info='value=' + value, fields={'custom.value': value}, nodes=[('Value', value, context['offset'] + 5, len(payload) - 5)])\n"
                    "    return None\n"
                )
            registry = reload_plugins(folder)
            self.assertIn("CustomProto", registry.names())
            self.assertIn("broken.py", registry.errors)
            frame = bytes(
                Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=1111, dport=2222, flags="PA") / Raw(load=b"CUST:abc")
            )
            parsed = parse_packet(frame)
            self.assertEqual(parsed.protocol, "CustomProto")
            self.assertEqual(parsed.fields["custom.value"], "abc")
            self.assertTrue(compile_filter("custom.value == abc").matches(parsed.fields, parsed.layers))


class NameResolutionTests(unittest.TestCase):
    def test_service_mac_and_dns_resolution(self) -> None:
        self.assertEqual(service_name(443), "https")
        self.assertEqual(service_name(6379), "redis")
        self.assertEqual(service_name(65432), "")
        self.assertEqual(mac_vendor("00:50:56:aa:bb:cc"), "VMware")
        self.assertEqual(mac_vendor("ff:ff:ff:ff:ff:ff"), "")

        engine = CaptureEngine()
        engine.generate_demo(16)
        resolver = NameResolver()
        resolver.add_records(engine.records)
        self.assertEqual(resolver.dns_count, 1)
        self.assertEqual(resolver.name_for_ip("93.184.216.34"), "example.com")
        self.assertEqual(resolver.ip_map.get("8.8.8.8"), None)

        http_record = next(r for r in engine.records if r.fields.get("http.request") == 1)
        info = resolver.annotate(http_record)
        self.assertEqual(info.get("destination_name"), "example.com")
        self.assertEqual(info.get("destination_service"), "http")

        with tempfile.TemporaryDirectory() as folder:
            oui_path = os.path.join(folder, "manuf.txt")
            with open(oui_path, "w", encoding="utf-8") as fh:
                fh.write("AA:BB:CC  Test Vendor Inc\n")
            added = resolver.add_oui_file(oui_path)
            self.assertEqual(added, 1)
            self.assertEqual(resolver.vendor_for_mac("aa:bb:cc:11:22:33"), "Test Vendor Inc")


class HttpExportTests(unittest.TestCase):
    def test_build_har_and_curl(self) -> None:
        flow = _http_flow(_sensitive_http_frames())
        har = build_har([flow])
        self.assertEqual(har["log"]["version"], "1.2")
        self.assertEqual(har["log"]["creator"]["name"], "PacketScope")
        entries = har["log"]["entries"]
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry["request"]["method"], "GET")
        self.assertEqual(entry["request"]["url"], "http://example.com/hello.txt?token=abc123")
        self.assertEqual(entry["response"]["status"], 200)
        self.assertEqual(entry["response"]["content"]["mimeType"], "application/json")
        self.assertIn('"password":"pw123"', entry["response"]["content"]["text"])
        headers = {item["name"].lower(): item["value"] for item in entry["request"]["headers"]}
        self.assertEqual(headers["authorization"], "Bearer secret-token")

        commands = build_curl_commands(flow)
        self.assertEqual(len(commands), 1)
        self.assertIn("curl 'http://example.com/hello.txt?token=abc123'", commands[0])
        self.assertIn("-H 'Authorization: Bearer secret-token'", commands[0])
        self.assertEqual(flow_to_curl(flow), commands[0])

        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "out.har")
            count = save_har([flow], path)
            self.assertEqual(count, 1)
            with open(path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            self.assertEqual(len(loaded["log"]["entries"]), 1)

    def test_har_and_curl_redaction(self) -> None:
        flow = _http_flow(_sensitive_http_frames())
        har = build_har([flow], redact=True)
        entry = har["log"]["entries"][0]
        self.assertEqual(entry["request"]["url"], "http://example.com/hello.txt?token=***")
        req_headers = {item["name"].lower(): item["value"] for item in entry["request"]["headers"]}
        self.assertEqual(req_headers["authorization"], "***")
        self.assertEqual(req_headers["cookie"], "***")
        self.assertEqual(entry["request"]["cookies"], [{"name": "sid", "value": "***"}])
        resp_headers = {item["name"].lower(): item["value"] for item in entry["response"]["headers"]}
        self.assertEqual(resp_headers["set-cookie"], "***")
        self.assertIn('"password":"***"', entry["response"]["content"]["text"])
        self.assertNotIn("pw123", json.dumps(entry))
        self.assertNotIn("secret-token", json.dumps(entry))

        command = build_curl_commands(flow, redact=True)[0]
        self.assertIn("token=***", command)
        self.assertIn("-H 'Authorization: ***'", command)
        self.assertNotIn("secret-token", command)


class PrivacyAuditTests(unittest.TestCase):
    def test_redaction_helpers(self) -> None:
        text = (
            "GET /x?token=abc HTTP/1.1\r\n"
            "Authorization: Bearer xyz123456\r\n"
            "Cookie: a=1; b=2\r\n"
            "X-API-Key: secretkey\r\n\r\n"
            '{"password":"p@ss","user":"bob","token":"tok"}'
        )
        redacted = redact_text(text)
        self.assertNotIn("abc", redacted.splitlines()[0])
        self.assertIn("token=***", redacted)
        self.assertIn("Authorization: ***", redacted)
        self.assertIn("Cookie: ***", redacted)
        self.assertIn("X-API-Key: ***", redacted)
        self.assertIn('"password":"***"', redacted)
        self.assertIn('"user":"bob"', redacted)
        self.assertIn('"token":"***"', redacted)
        self.assertEqual(redact_url("http://h/p?password=123&a=1"), "http://h/p?password=***&a=1")
        self.assertEqual(redact_headers([("Authorization", "x"), ("X-Test", "ok")]), [("Authorization", "***"), ("X-Test", "ok")])
        self.assertEqual(redact_body(b'{"secret":"abc"}', "application/json"), b'{"secret":"***"}')
        binary = b"\x89PNG\r\n\x1a\n\x00\x00"
        self.assertEqual(redact_body(binary, "image/png"), binary)

    def test_audit_log_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "audit.log")
            audit = AuditLog(path)
            audit.record("export_har", "out.har", entries=3)
            audit.record("load_keylog", "keys.log", keys=5)
            self.assertEqual(len(audit.entries), 2)
            with open(path, "r", encoding="utf-8") as fh:
                lines = [json.loads(line) for line in fh if line.strip()]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0]["action"], "export_har")
            self.assertEqual(lines[0]["entries"], 3)
            self.assertIn("time", lines[0])
            self.assertEqual(audit.write_error, "")


class ColoringTests(unittest.TestCase):
    def test_default_rules(self) -> None:
        engine = ColoringEngine()
        fg, bg = engine.color_for({"protocol": "HTTP"}, ["Ethernet", "IPv4", "TCP", "HTTP"])
        self.assertEqual(fg, "#1b6e3a")
        self.assertIsNone(bg)
        fg, bg = engine.color_for(
            {"protocol": "TCP", "expert.severity": ["Error"]},
            ["Ethernet", "IPv4", "TCP"],
        )
        self.assertEqual((fg, bg), ("#b71c1c", "#fdecea"))
        self.assertEqual(engine.invalid_rules(), [])

    def test_custom_priority_disable_and_invalid(self) -> None:
        rules = [
            ColoringRule("第一条命中", "dns", "#111111", "#eeeeee"),
            ColoringRule("disabled", "http", "#222222", "", enabled=False),
            ColoringRule("bad", "unknown.field == 1", "#333333", ""),
            ColoringRule("fallback", "http", "#444444", ""),
        ]
        engine = ColoringEngine(rules)
        self.assertEqual(engine.color_for({"protocol": "DNS"}, ["DNS"]), ("#111111", "#eeeeee"))
        self.assertEqual(engine.color_for({"protocol": "HTTP"}, ["HTTP"]), ("#444444", None))
        self.assertEqual(len(engine.invalid_rules()), 1)
        self.assertIsNone(engine.color_for({"protocol": "TCP"}, ["TCP"])[0])


class RemoteAndCliP2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tempdir = tempfile.TemporaryDirectory()
        cls.folder = cls.tempdir.name
        cls.pcapng = os.path.join(cls.folder, "http.pcapng")
        with PcapWriter(cls.pcapng) as writer:
            for index, raw in enumerate(_sensitive_http_frames()):
                writer.write(1700000000.0 + index * 0.2, raw, linktype=1)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tempdir.cleanup()

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_har_curl_redact_audit(self) -> None:
        har_path = os.path.join(self.folder, "redacted.har")
        audit_path = os.path.join(self.folder, "audit.jsonl")
        code, stdout, stderr = self._run_cli(
            [
                "read", self.pcapng, "--format", "csv", "--output", os.path.join(self.folder, "out.csv"),
                "--redact", "--har", har_path, "--curl", "0", "--audit-log", audit_path,
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("token=***", stdout)
        self.assertIn("-H 'Authorization: ***'", stdout)
        self.assertNotIn("secret-token", stdout)
        with open(har_path, "r", encoding="utf-8") as fh:
            har = json.load(fh)
        entry = har["log"]["entries"][0]
        self.assertEqual(entry["request"]["url"], "http://example.com/hello.txt?token=***")
        self.assertNotIn("pw123", json.dumps(entry))
        with open(audit_path, "r", encoding="utf-8") as fh:
            actions = [json.loads(line)["action"] for line in fh if line.strip()]
        self.assertIn("export_har", actions)
        self.assertIn("read_file", actions)

        curl_out = os.path.join(self.folder, "curl.txt")
        code, stdout, stderr = self._run_cli(
            ["read", self.pcapng, "--format", "csv", "--output", curl_out, "--curl", "0"]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("Authorization: Bearer secret-token", stdout)

    def test_cli_resolve_name(self) -> None:
        engine = CaptureEngine()
        engine.generate_demo(16)
        demo_path = os.path.join(self.folder, "demo.pcapng")
        saved, error = engine.save_pcap(demo_path)
        self.assertTrue(saved, error)
        json_path = os.path.join(self.folder, "resolved.json")
        code, _stdout, stderr = self._run_cli(
            ["read", demo_path, "--filter", "http.request", "--format", "json", "--output", json_path, "--resolve"]
        )
        self.assertEqual(code, 0, stderr)
        with open(json_path, "r", encoding="utf-8") as fh:
            records = json.load(fh)
        self.assertTrue(records)
        self.assertEqual(records[0].get("destination_name"), "example.com")
        self.assertEqual(records[0].get("destination_service"), "http")

    def test_cli_remote_pipe(self) -> None:
        emitter = os.path.join(self.folder, "emit.py")
        with open(emitter, "w", encoding="utf-8") as fh:
            fh.write("import sys\nsys.stdout.buffer.write(open(sys.argv[1], 'rb').read())\n")
        output = os.path.join(self.folder, "remote.pcapng")
        command = f'"{sys.executable}" "{emitter}" "{self.pcapng}"'
        code, stdout, stderr = self._run_cli(["remote", "--command", command, "--count", "4", "--output", output])
        self.assertEqual(code, 0, stderr)
        self.assertIn("读取 4 个数据包", stdout)
        reader = CaptureEngine()
        records, error = reader.open_pcap(output)
        self.assertEqual(error, "")
        self.assertEqual(len(records), 4)
        self.assertEqual(sum(1 for r in records if r.protocol == "HTTP"), 2)


if __name__ == "__main__":
    unittest.main()
