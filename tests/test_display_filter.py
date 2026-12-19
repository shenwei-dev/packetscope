"""显示过滤器单元测试。"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.display_filter import FilterSyntaxError, compile_filter

HTTP_FIELDS = {
    "frame.number": 5,
    "frame.len": 120,
    "protocol": "HTTP",
    "ip.src": "192.168.1.10",
    "ip.dst": "93.184.216.34",
    "ip.addr": ["192.168.1.10", "93.184.216.34"],
    "tcp.port": [50000, 80],
    "tcp.srcport": 50000,
    "tcp.dstport": 80,
    "tcp.flags": 0x18,
    "tcp.flags.syn": 0,
    "tcp.flags.ack": 1,
    "tcp.stream": 1,
    "http.request": 1,
    "http.response": 0,
    "http.request.method": "GET",
    "http.host": "example.com",
    "http.request.uri": "/index.html",
}
HTTP_LAYERS = ["Ethernet", "IPv4", "TCP", "HTTP"]

DNS_FIELDS = {
    "frame.number": 2,
    "frame.len": 74,
    "protocol": "DNS",
    "ip.src": "192.168.1.10",
    "ip.dst": "8.8.8.8",
    "ip.addr": ["192.168.1.10", "8.8.8.8"],
    "udp.port": [53000, 53],
    "dns.qname": "example.com",
    "dns.qtype": "A",
    "dns.flags.response": 0,
}
DNS_LAYERS = ["Ethernet", "IPv4", "UDP", "DNS"]

TLS_FIELDS = {
    "protocol": "TLS",
    "ip.addr": ["10.0.0.1", "1.1.1.1"],
    "tcp.port": [51000, 443],
    "tls.sni": "Secure.Example",
    "tls.ja3": "a" * 32,
    "expert.severity": ["Warning"],
}
TLS_LAYERS = ["Ethernet", "IPv4", "TCP", "TLS"]


def matches(expr: str, fields: dict, layers: list) -> bool:
    return compile_filter(expr).matches(fields, layers)


class DisplayFilterTests(unittest.TestCase):
    def test_numeric_comparisons(self) -> None:
        self.assertTrue(matches("frame.len > 100 && frame.len <= 120", HTTP_FIELDS, HTTP_LAYERS))
        self.assertFalse(matches("frame.len > 120", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("tcp.port == 80", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("tcp.port != 443", HTTP_FIELDS, HTTP_LAYERS))
        self.assertFalse(matches("tcp.port != 80", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("tcp.flags.ack == 1", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("tcp.flags.syn == 0", HTTP_FIELDS, HTTP_LAYERS))

    def test_boolean_fields_existence(self) -> None:
        self.assertTrue(matches("http.request", HTTP_FIELDS, HTTP_LAYERS))
        self.assertFalse(matches("http.response", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("!http.response", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("tcp.stream", HTTP_FIELDS, HTTP_LAYERS))
        # 不存在的字段按存在性判断为 False，其否定为 True
        self.assertFalse(matches("dns.qname", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("!dns.qname", HTTP_FIELDS, HTTP_LAYERS))

    def test_string_contains_and_regex(self) -> None:
        self.assertTrue(matches("http.host contains example", HTTP_FIELDS, HTTP_LAYERS))
        self.assertFalse(matches("http.host contains Example", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches('http.request.uri ~ "^/index"', HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("http.host matches EXAMPLE\\.COM", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches('http.request.method == "GET"', HTTP_FIELDS, HTTP_LAYERS))
        self.assertFalse(matches("http.request.method == get", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("protocol == http", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("expert.severity == Warning", TLS_FIELDS, TLS_LAYERS))

    def test_ip_and_cidr(self) -> None:
        self.assertTrue(matches("ip.addr == 192.168.1.10", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("ip.src == 192.168.1.10", HTTP_FIELDS, HTTP_LAYERS))
        self.assertFalse(matches("ip.dst == 192.168.1.10", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("ip.addr == 93.184.216.34", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("ip.addr == 192.168.1.0/24", HTTP_FIELDS, HTTP_LAYERS))
        self.assertFalse(matches("ip.addr == 10.0.0.0/8", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("ip.addr != 10.0.0.1", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("ip.dst == 8.8.8.8", DNS_FIELDS, DNS_LAYERS))

    def test_protocol_shorthand(self) -> None:
        self.assertTrue(matches("http", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("tcp", HTTP_FIELDS, HTTP_LAYERS))
        self.assertFalse(matches("udp", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("dns && udp.port == 53", DNS_FIELDS, DNS_LAYERS))
        self.assertTrue(matches("ip && tcp && http.request", HTTP_FIELDS, HTTP_LAYERS))
        self.assertFalse(matches("dns", HTTP_FIELDS, HTTP_LAYERS))

    def test_logic_precedence_and_parentheses(self) -> None:
        # && 优先级高于 ||：dns || (http && tcp.port == 443) => dns 为假, 后半为假
        self.assertFalse(matches("dns || http && tcp.port == 443", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("(dns || http) && tcp.port == 80", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("tcp.port == 443 || tcp.port == 80", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("not dns and http", HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("http.host ~ EXAMPLE && !(tcp.port == 443)", HTTP_FIELDS, HTTP_LAYERS))

    def test_combined_realistic_filters(self) -> None:
        self.assertTrue(matches('http.request && ip.addr == 192.168.1.0/24 && http.host contains "example"', HTTP_FIELDS, HTTP_LAYERS))
        self.assertTrue(matches("dns.qname == example.com", DNS_FIELDS, DNS_LAYERS))
        self.assertFalse(matches("dns.qname == example.com", HTTP_FIELDS, HTTP_LAYERS))
        # contains 区分大小写，~ 正则不区分大小写
        self.assertTrue(matches('tls.sni contains "Secure" && tls.sni ~ "^secure"', TLS_FIELDS, TLS_LAYERS))
        self.assertFalse(matches('tls.sni contains "secure"', TLS_FIELDS, TLS_LAYERS))

    def test_syntax_errors(self) -> None:
        bad_expressions = [
            "",
            "   ",
            "unknown.field == 1",
            "http.host ==",
            "http.host == example.com extra",
            "(http.host == example.com",
            "http.host == example.com)",
            "frame.len > abc",
            "http.host contains",
            "tcp.flags.syn ~ 1",
            "ip.addr == not-an-ip",
            "http.host ~ '['",
            "!",
            "@",
            "http.host = example.com",
        ]
        for expr in bad_expressions:
            with self.subTest(expr=expr):
                with self.assertRaises(FilterSyntaxError):
                    compile_filter(expr)

    def test_quoted_values_with_spaces(self) -> None:
        fields = {"http.user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "http.host": "a b"}
        self.assertTrue(matches('http.user_agent contains "Windows NT"', fields, ["HTTP"]))
        self.assertTrue(matches("http.host == 'a b'", fields, ["HTTP"]))


if __name__ == "__main__":
    unittest.main()
