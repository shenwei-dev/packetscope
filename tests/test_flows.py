"""会话跟踪、TCP 重组、HTTP 流解码与 Follow Stream 测试。"""
from __future__ import annotations

import gzip
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP

from app.dissect import parse_packet
from app.flows import FlowTracker, follow_events, parse_http_messages
from app.capture import build_record


def _tcp(raw_list, src, dst, sport, dport, seq, flags, payload=b"", ack=0, window=65535):
    packet = Ether() / IP(src=src, dst=dst) / TCP(
        sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, window=window
    )
    if payload:
        packet = packet / Raw(load=payload)
    raw_list.append(bytes(packet))


def _feed(tracker: FlowTracker, raw: bytes, number: int, ts: float):
    parsed = parse_packet(raw)
    tracker.process(parsed, number, ts, len(raw))
    return parsed


class FlowTests(unittest.TestCase):
    def test_tcp_reassembly_retransmission_and_out_of_order(self) -> None:
        frames = []
        _tcp(frames, "10.0.0.2", "10.0.0.1", 40000, 80, 1000, "S")
        _tcp(frames, "10.0.0.2", "10.0.0.1", 40000, 80, 1001, "PA", b"Hello ")
        _tcp(frames, "10.0.0.2", "10.0.0.1", 40000, 80, 1012, "PA", b"!!!")  # 与前面有空缺
        _tcp(frames, "10.0.0.2", "10.0.0.1", 40000, 80, 1007, "PA", b"World")  # 乱序填补缺口
        _tcp(frames, "10.0.0.2", "10.0.0.1", 40000, 80, 1001, "PA", b"Hello ")  # 完整重传

        tracker = FlowTracker()
        parsed_list = [_feed(tracker, raw, i + 1, 1.0 + i * 0.1) for i, raw in enumerate(frames)]
        self.assertEqual(len(tracker.flows), 1)
        flow = next(iter(tracker.flows.values()))
        self.assertEqual(flow.stream_id, 0)
        self.assertEqual(flow.client, ("10.0.0.2", 40000))
        self.assertEqual(flow.server, ("10.0.0.1", 80))
        self.assertEqual(flow.packets, 5)
        self.assertEqual(flow.retransmissions, 1)
        self.assertEqual(flow.out_of_order, 2)
        self.assertEqual(flow.reassemble(0), b"Hello World!!!")
        self.assertEqual(parsed_list[1].fields["tcp.stream"], 0)
        self.assertTrue(any("Retransmission" in e.message for e in parsed_list[4].expert))
        self.assertTrue(any("Out-of-Order" in e.message for e in parsed_list[2].expert))
        self.assertTrue(any("填补缺口" in e.message for e in parsed_list[3].expert))
        row = flow.conversations_row()
        self.assertEqual(row["proto"], "TCP")
        self.assertEqual(row["packets"], 5)
        self.assertEqual(row["retrans"], 1)
        self.assertEqual(row["client"], "10.0.0.2:40000")

    def test_tcp_zero_window_and_rst_expert(self) -> None:
        frames = []
        _tcp(frames, "10.0.0.2", "10.0.0.1", 40001, 80, 1, "S")
        _tcp(frames, "10.0.0.1", "10.0.0.2", 80, 40001, 500, "SA", ack=2)
        _tcp(frames, "10.0.0.1", "10.0.0.2", 80, 40001, 501, "A", ack=2, window=0)
        _tcp(frames, "10.0.0.2", "10.0.0.1", 40001, 80, 2, "R")
        tracker = FlowTracker()
        parsed = [_feed(tracker, raw, i + 1, 1.0 + i * 0.1) for i, raw in enumerate(frames)]
        self.assertTrue(any("Zero Window" in e.message for e in parsed[2].expert))
        self.assertTrue(any("RST" in e.message for e in parsed[3].expert))

    def test_http_follow_stream_with_gzip_response(self) -> None:
        request = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n"
        body_plain = b"<html><body>Hello PacketScope</body></html>"
        body_gz = gzip.compress(body_plain)
        response = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html\r\n"
            b"Content-Encoding: gzip\r\n"
            + f"Content-Length: {len(body_gz)}\r\n\r\n".encode()
            + body_gz
        )
        frames = []
        _tcp(frames, "10.0.0.2", "10.0.0.1", 40100, 80, 1000, "S")
        _tcp(frames, "10.0.0.2", "10.0.0.1", 40100, 80, 1001, "PA", request)
        _tcp(frames, "10.0.0.1", "10.0.0.2", 80, 40100, 5000, "SA", ack=1001 + len(request))
        _tcp(frames, "10.0.0.1", "10.0.0.2", 80, 40100, 5001, "PA", response, ack=1001 + len(request))

        tracker = FlowTracker()
        for i, raw in enumerate(frames):
            _feed(tracker, raw, i + 1, 2.0 + i * 0.1)
        flow = next(iter(tracker.flows.values()))
        self.assertEqual(flow.app_protocol, "HTTP")
        self.assertEqual(flow.reassemble(0), request)
        self.assertEqual(flow.reassemble(1), response)

        events = follow_events(flow, "ascii")
        self.assertEqual([d for d, _ in events], ["C", "S"])
        self.assertIn("GET /index.html HTTP/1.1", events[0][1])
        self.assertIn("Host: example.com", events[0][1])
        self.assertIn("HTTP/1.1 200 OK", events[1][1])
        self.assertIn("Hello PacketScope", events[1][1])
        self.assertNotIn("\\x1f\\x8b", events[1][1])

        hex_events = follow_events(flow, "hex")
        self.assertTrue(any("GET /index.html" in text for _, text in hex_events))

    def test_http_chunked_body_decoding(self) -> None:
        data = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
        )
        messages = parse_http_messages(data)
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0].start_line, "HTTP/1.1 200 OK")
        self.assertEqual(messages[0].body, b"Wikipedia")
        self.assertTrue(messages[0].complete)

    def test_udp_flow_and_dns_application_protocol(self) -> None:
        query = bytes(Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=53000, dport=53) / DNS(id=1, qd=DNSQR(qname="example.com")))
        response = bytes(
            Ether()
            / IP(src="8.8.8.8", dst="192.168.1.10")
            / UDP(sport=53, dport=53000)
            / DNS(id=1, qr=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="93.184.216.34"))
        )
        tracker = FlowTracker()
        parsed_q = _feed(tracker, query, 1, 10.0)
        parsed_r = _feed(tracker, response, 2, 10.05)
        self.assertEqual(len(tracker.flows), 1)
        flow = next(iter(tracker.flows.values()))
        self.assertEqual(flow.proto, "UDP")
        self.assertEqual(flow.app_protocol, "DNS")
        self.assertEqual(flow.stream_id, 0)
        self.assertEqual(parsed_q.fields["udp.stream"], 0)
        self.assertEqual(parsed_r.fields["udp.stream"], 0)
        self.assertEqual(flow.packets, 2)
        self.assertEqual(flow.reassemble(0), parsed_q.payload)
        self.assertEqual(flow.reassemble(1), parsed_r.payload)
        events = follow_events(flow, "ascii")
        self.assertEqual([d for d, _ in events], ["C", "S"])
        self.assertTrue(events[0][1].strip())
        hex_events = follow_events(flow, "hex")
        self.assertTrue(hex_events)
        self.assertEqual([d for d, _ in hex_events], ["C", "S"])

    def test_record_builder_attaches_stream_and_frame_fields(self) -> None:
        tracker = FlowTracker()
        raw = bytes(
            Ether()
            / IP(src="10.0.0.2", dst="10.0.0.1")
            / TCP(sport=40000, dport=80, seq=1, flags="PA")
            / Raw(load=b"GET / HTTP/1.1\r\nHost: h\r\n\r\n")
        )
        record = build_record(raw, 1, 123.5, tracker=tracker)
        self.assertEqual(record.fields["tcp.stream"], 0)
        self.assertEqual(record.fields["frame.number"], 1)
        self.assertEqual(record.fields["frame.time"], 123.5)
        self.assertIn("TCP:HTTP", record.fields["frame.protocols"])
        self.assertIs(tracker.find_flow_for_packet(record.fields, record.source, record.destination), next(iter(tracker.flows.values())))


if __name__ == "__main__":
    unittest.main()
