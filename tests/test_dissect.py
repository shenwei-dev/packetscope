"""协议解析器单元测试。"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, ICMP, IP, Raw, TCP, UDP

from app.capture import build_record
from app.dissect import parse_packet
from app.models import FieldNode


def _find_node(nodes, name: str):
    for node in nodes:
        if node.name == name:
            return node
        found = _find_node(node.children, name)
        if found is not None:
            return found
    return None


def _tls_client_hello(sni: str = "example.com") -> bytes:
    host = sni.encode("ascii")
    entry = b"\x00" + len(host).to_bytes(2, "big") + host
    sni_list = len(entry).to_bytes(2, "big") + entry
    sni_ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    alpn_entry = b"\x02h2\x08http/1.1"
    alpn_list = len(alpn_entry).to_bytes(2, "big") + alpn_entry
    alpn_ext = b"\x00\x10" + len(alpn_list).to_bytes(2, "big") + alpn_list
    groups = b"\x00\x0a\x00\x04\x00\x1d\x00\x17"
    versions = b"\x00\x2b\x00\x05\x04\x03\x04\x03\x03"
    exts = sni_ext + alpn_ext + groups + versions
    ciphers = bytes.fromhex("130113031302c02fc030")
    body = (
        b"\x03\x03" + bytes(range(32)) + b"\x00"
        + len(ciphers).to_bytes(2, "big") + ciphers + b"\x01\x00"
        + len(exts).to_bytes(2, "big") + exts
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


class DissectTests(unittest.TestCase):
    def test_http_request_fields_and_byte_offsets(self) -> None:
        frame = (
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="192.168.1.10", dst="93.184.216.34")
            / TCP(sport=50000, dport=80, flags="PA", seq=100, ack=1)
            / Raw(load=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: PacketScope\r\n\r\n")
        )
        raw = bytes(frame)
        parsed = parse_packet(raw)
        self.assertEqual(parsed.protocol, "HTTP")
        self.assertEqual(parsed.layers, ["Ethernet", "IPv4", "TCP", "HTTP"])
        self.assertEqual(parsed.info, "GET /index.html HTTP/1.1")
        self.assertEqual(parsed.fields["http.request.method"], "GET")
        self.assertEqual(parsed.fields["http.request.uri"], "/index.html")
        self.assertEqual(parsed.fields["http.host"], "example.com")
        self.assertEqual(parsed.fields["http.user_agent"], "PacketScope")
        self.assertEqual(parsed.fields["tcp.checksum.status"], "good")
        self.assertEqual(parsed.fields["tcp.flags.ack"], 1)
        self.assertEqual(parsed.fields["tcp.flags.syn"], 0)

        tcp_node = _find_node(parsed.tree, "Transmission Control Protocol")
        self.assertIsNotNone(tcp_node)
        self.assertIsInstance(tcp_node, FieldNode)
        self.assertEqual(tcp_node.offset, 34)
        self.assertEqual(tcp_node.length, 20)

        http_node = _find_node(parsed.tree, "Hypertext Transfer Protocol")
        self.assertIsNotNone(http_node)
        payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: PacketScope\r\n\r\n"
        self.assertEqual(raw[http_node.offset:http_node.offset + len(payload)], payload)

        host_node = _find_node(parsed.tree, "Host")
        self.assertIsNotNone(host_node)
        self.assertEqual(raw[host_node.offset:host_node.offset + host_node.length], b"Host: example.com")

        record = build_record(raw, 5, 1700000000.0)
        self.assertEqual(record.number, 5)
        self.assertEqual(record.protocol, "HTTP")
        self.assertIn("GET", record.hexdump)
        self.assertEqual(record.fields["frame.number"], 5)
        # 帧长度与 IP 总长一致
        self.assertEqual(record.fields["ip.len"], len(raw) - 14)

    def test_http_response_detection_and_error_expert(self) -> None:
        response = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\n\r\nbusy"
        frame = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=80, dport=40000, flags="PA") / Raw(load=response)
        parsed = parse_packet(bytes(frame))
        self.assertEqual(parsed.protocol, "HTTP")
        self.assertEqual(parsed.info, "HTTP/1.1 503 Service Unavailable")
        self.assertEqual(parsed.fields["http.response.code"], 503)
        self.assertEqual(parsed.fields["http.content_type"], "text/plain")
        self.assertTrue(any("503" in e.message for e in parsed.expert))

    def test_port_independent_protocol_detection(self) -> None:
        # 80 端口上不是 HTTP 的载荷不应被误判为 HTTP
        frame = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80, flags="PA") / Raw(load=b"\x01\x02\x03random-binary")
        parsed = parse_packet(bytes(frame))
        self.assertEqual(parsed.protocol, "TCP")
        # 非 80 端口上的 HTTP 仍能被识别
        frame2 = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=8081, flags="PA") / Raw(load=b"GET /api HTTP/1.1\r\nHost: api.local\r\n\r\n")
        parsed2 = parse_packet(bytes(frame2))
        self.assertEqual(parsed2.protocol, "HTTP")
        self.assertEqual(parsed2.fields["http.host"], "api.local")

    def test_dns_query_and_response(self) -> None:
        query = bytes(
            Ether()
            / IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=53000, dport=53)
            / DNS(id=0x1A2B, rd=1, qd=DNSQR(qname="example.com", qtype="A"))
        )
        parsed = parse_packet(query)
        self.assertEqual(parsed.protocol, "DNS")
        self.assertEqual(parsed.info, "Standard query 0x1a2b A example.com")
        self.assertEqual(parsed.fields["dns.qname"], "example.com")
        self.assertEqual(parsed.fields["dns.qtype"], "A")
        self.assertEqual(parsed.fields["dns.flags.response"], 0)
        self.assertEqual(parsed.fields["dns.id"], 0x1A2B)

        response = bytes(
            Ether()
            / IP(src="8.8.8.8", dst="192.168.1.10")
            / UDP(sport=53, dport=53000)
            / DNS(
                id=0x1A2B,
                qr=1,
                rd=1,
                ra=1,
                qd=DNSQR(qname="example.com", qtype="A"),
                an=DNSRR(rrname="example.com", type="A", ttl=60, rdata="93.184.216.34"),
            )
        )
        parsed_resp = parse_packet(response)
        self.assertEqual(parsed_resp.protocol, "DNS")
        self.assertIn("Standard query response 0x1a2b", parsed_resp.info)
        self.assertIn("93.184.216.34", parsed_resp.info)
        self.assertEqual(parsed_resp.fields["dns.answer"], ["93.184.216.34"])
        self.assertEqual(parsed_resp.fields["dns.count.answers"], 1)
        self.assertEqual(parsed_resp.expert, [])

    def test_dns_nxdomain_expert(self) -> None:
        frame = Ether() / IP(src="8.8.8.8", dst="192.168.1.10") / UDP(sport=53, dport=53000) / DNS(
            id=0x2222, qr=1, rcode=3, qd=DNSQR(qname="missing.example")
        )
        parsed = parse_packet(bytes(frame))
        self.assertEqual(parsed.protocol, "DNS")
        self.assertIn("NXDOMAIN", parsed.info)
        self.assertTrue(any(e.severity == "Warning" and "NXDOMAIN" in e.message for e in parsed.expert))

    def test_tls_client_hello_sni_alpn_ja3(self) -> None:
        frame = (
            Ether()
            / IP(src="192.168.1.10", dst="93.184.216.34")
            / TCP(sport=50000, dport=443, flags="PA")
            / Raw(load=_tls_client_hello("secure.example"))
        )
        parsed = parse_packet(bytes(frame))
        self.assertEqual(parsed.protocol, "TLS")
        self.assertEqual(parsed.layers, ["Ethernet", "IPv4", "TCP", "TLS"])
        self.assertEqual(parsed.fields["tls.handshake.type"], 1)
        self.assertEqual(parsed.fields["tls.sni"], "secure.example")
        self.assertEqual(parsed.fields["tls.handshake.extensions_server_name"], "secure.example")
        self.assertEqual(parsed.fields["tls.handshake.extensions_alpn_str"], "h2,http/1.1")
        self.assertIn("SNI=secure.example", parsed.info)
        self.assertEqual(len(parsed.fields["tls.ja3"]), 32)
        self.assertTrue(parsed.fields["tls.ja3.string"].startswith("771,"))

    def test_arp_icmp_and_vlan(self) -> None:
        arp = parse_packet(bytes(Ether() / ARP(psrc="192.168.1.10", pdst="192.168.1.1")))
        self.assertEqual(arp.protocol, "ARP")
        self.assertIn("Who has 192.168.1.1", arp.info)
        self.assertEqual(arp.fields["arp.src.proto_ipv4"], "192.168.1.10")

        icmp = parse_packet(bytes(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / ICMP(type=8, id=1, seq=2)))
        self.assertEqual(icmp.protocol, "ICMP")
        self.assertEqual(icmp.fields["icmp.type"], 8)
        self.assertIn("Echo (ping) request", icmp.info)

        # VLAN 帧（手工构造 802.1Q 标签）
        inner = bytes(IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1000, dport=2000) / Raw(load=b"abc"))
        vlan = bytes(Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb", type=0x8100)) + b"\x00\x64\x08\x00" + inner
        parsed = parse_packet(vlan)
        self.assertIn("VLAN", parsed.layers)
        self.assertEqual(parsed.fields["vlan.id"], 100)
        self.assertEqual(parsed.fields["udp.dstport"], 2000)
        self.assertEqual(parsed.protocol, "UDP")

    def test_checksum_status_without_noisy_expert(self) -> None:
        frame = bytearray(
            bytes(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1, dport=2, flags="PA") / Raw(load=b"hello"))
        )
        parsed_ok = parse_packet(bytes(frame))
        self.assertEqual(parsed_ok.fields["tcp.checksum.status"], "good")
        # TCP 校验和位于 Ethernet(14) + IPv4(20) + 16 = 50
        frame[50] ^= 0xFF
        parsed_bad = parse_packet(bytes(frame))
        self.assertEqual(parsed_bad.fields["tcp.checksum.status"], "bad")
        self.assertEqual(parsed_bad.expert, [])

    def test_malformed_and_truncated_packets_are_safe(self) -> None:
        samples = [
            b"",
            b"\x00",
            b"\x00\x01\x02\x03",
            bytes(Ether())[:10],
            bytes(Ether() / IP())[:25],
            bytes(Ether() / IP() / TCP())[:40],
            bytes(Ether() / IP() / UDP() / Raw(load=b"\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))[:40],
            bytes(Ether() / IP() / TCP(dport=443) / Raw(load=b"\x16\x03\x01\x00\x40\xff" + b"\x00" * 20)),
            b"\xff" * 64,
        ]
        for sample in samples:
            parsed = parse_packet(sample)
            self.assertIsInstance(parsed.info, str)
            self.assertIsInstance(parsed.layers, list)


if __name__ == "__main__":
    unittest.main()
