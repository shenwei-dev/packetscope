"""TLS 1.2 / TLS 1.3 密钥日志解密与 Follow Stream 集成测试。

使用 Python ssl.MemoryBIO 与真实 OpenSSL 握手生成测试流量与 SSLKEYLOGFILE，
避免依赖外部网络。
"""
from __future__ import annotations

import datetime
import os
import ssl
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.flows import Flow, follow_events, follow_stream
from app.tls_decrypt import KeyLog, decrypt_tls_streams, load_keylog, parse_keylog

REQUEST = b"GET /secret HTTP/1.1\r\nHost: example.com\r\n\r\n"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"


def _make_cert(directory: str) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(directory, "cert.pem")
    key_path = os.path.join(directory, "key.pem")
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as fh:
        fh.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


def run_tls_exchange(cert_path: str, key_path: str, version: ssl.TLSVersion, ciphers: str | None = None):
    """执行一次内存 TLS 握手与 HTTP 交换，返回 (client_raw, server_raw, keylog_path, cipher_name)。"""
    folder = tempfile.mkdtemp(prefix="packetscope_tls_")
    keylog_path = os.path.join(folder, "keylog.txt")
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert_path, key_path)
    server_ctx.minimum_version = version
    server_ctx.maximum_version = version
    server_ctx.keylog_filename = keylog_path
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.check_hostname = False
    client_ctx.verify_mode = ssl.CERT_NONE
    client_ctx.minimum_version = version
    client_ctx.maximum_version = version
    if ciphers:
        server_ctx.set_ciphers(ciphers)
        client_ctx.set_ciphers(ciphers)

    c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    client_ssl = client_ctx.wrap_bio(c_in, c_out, server_side=False, server_hostname="localhost")
    server_ssl = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    client_raw = bytearray()
    server_raw = bytearray()

    c_done = s_done = False
    for _ in range(100):
        if not c_done:
            try:
                client_ssl.do_handshake()
                c_done = True
            except ssl.SSLWantReadError:
                pass
        if not s_done:
            try:
                server_ssl.do_handshake()
                s_done = True
            except ssl.SSLWantReadError:
                pass
        if s_out.pending:
            chunk = s_out.read()
            server_raw += chunk
            c_in.write(chunk)
        if c_out.pending:
            chunk = c_out.read()
            client_raw += chunk
            s_in.write(chunk)
        if c_done and s_done and not s_out.pending and not c_out.pending:
            break

    client_ssl.write(REQUEST)
    while c_out.pending:
        chunk = c_out.read()
        client_raw += chunk
        s_in.write(chunk)
    server_got = server_ssl.read(4096)
    assert server_got == REQUEST, server_got

    server_ssl.write(RESPONSE)
    while s_out.pending:
        chunk = s_out.read()
        server_raw += chunk
        c_in.write(chunk)
    client_got = client_ssl.read(4096)
    assert client_got == RESPONSE, client_got
    return bytes(client_raw), bytes(server_raw), keylog_path, client_ssl.cipher()[0]


class TlsDecryptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cert_dir = tempfile.mkdtemp(prefix="packetscope_cert_")
        cls.cert_path, cls.key_path = _make_cert(cls.cert_dir)
        cls.exchange13 = run_tls_exchange(cls.cert_path, cls.key_path, ssl.TLSVersion.TLSv1_3)
        cls.exchange12_gcm = run_tls_exchange(
            cls.cert_path, cls.key_path, ssl.TLSVersion.TLSv1_2, "ECDHE-RSA-AES128-GCM-SHA256"
        )
        cls.exchange12_cbc = run_tls_exchange(
            cls.cert_path, cls.key_path, ssl.TLSVersion.TLSv1_2, "ECDHE-RSA-AES128-SHA256"
        )

    def test_tls13_decrypt_with_real_openssl_keylog(self) -> None:
        client_raw, server_raw, keylog_path, _cipher = self.exchange13
        keylog = load_keylog(keylog_path)
        self.assertGreater(keylog.count, 0)
        result = decrypt_tls_streams(client_raw, server_raw, keylog)
        self.assertTrue(result.success, result.reason)
        self.assertEqual(result.version, "TLS 1.3")
        self.assertEqual(result.client_plaintext, REQUEST)
        self.assertEqual(result.server_plaintext, RESPONSE)
        self.assertEqual(result.records_failed, 0)
        self.assertGreaterEqual(result.records_decrypted, 2)

    def test_tls12_gcm_decrypt(self) -> None:
        client_raw, server_raw, keylog_path, _cipher = self.exchange12_gcm
        result = decrypt_tls_streams(client_raw, server_raw, load_keylog(keylog_path))
        self.assertTrue(result.success, result.reason)
        self.assertEqual(result.version, "TLS 1.2")
        self.assertEqual(result.client_plaintext, REQUEST)
        self.assertEqual(result.server_plaintext, RESPONSE)

    def test_tls12_cbc_encrypt_then_mac_decrypt(self) -> None:
        client_raw, server_raw, keylog_path, _cipher = self.exchange12_cbc
        result = decrypt_tls_streams(client_raw, server_raw, load_keylog(keylog_path))
        self.assertTrue(result.success, result.reason)
        self.assertEqual(result.version, "TLS 1.2")
        self.assertEqual(result.client_plaintext, REQUEST)
        self.assertEqual(result.server_plaintext, RESPONSE)

    def test_missing_keylog_reports_reason(self) -> None:
        client_raw, server_raw, _path, _cipher = self.exchange13
        result = decrypt_tls_streams(client_raw, server_raw, KeyLog())
        self.assertFalse(result.success)
        self.assertIn("密钥日志", result.reason)

    def test_wrong_master_secret_fails_cleanly(self) -> None:
        client_raw, server_raw, _path, _cipher = self.exchange12_gcm
        keylog = parse_keylog("CLIENT_RANDOM " + "00" * 32 + " " + "11" * 48)
        result = decrypt_tls_streams(client_raw, server_raw, keylog)
        self.assertFalse(result.success)
        self.assertTrue(result.reason)

    def test_parse_keylog_ignores_invalid_lines(self) -> None:
        text = "# comment\nCLIENT_RANDOM " + "ab" * 32 + " " + "cd" * 48 + "\nbad line\nXYZ 1 2\n"
        keylog = parse_keylog(text)
        self.assertEqual(len(keylog.master), 1)
        self.assertEqual(keylog.master["ab" * 32], bytes.fromhex("cd" * 48))

    def test_follow_stream_decrypts_tls_http(self) -> None:
        client_raw, server_raw, keylog_path, _cipher = self.exchange13
        keylog = load_keylog(keylog_path)
        flow = Flow(
            proto="TCP",
            stream_id=7,
            client=("10.0.0.2", 50000),
            server=("10.0.0.1", 443),
            key=("TCP", ("10.0.0.1", 443), ("10.0.0.2", 50000)),
            app_protocol="TLS",
        )
        # 模拟乱序到达的 TCP 分段
        client_part1, client_part2 = client_raw[:60], client_raw[60:]
        flow.segments[0].extend([(0.2, len(client_part1), client_part2), (0.1, 0, client_part1)])
        flow.segments[1].append((0.3, 0, server_raw))
        result = follow_stream(flow, "ascii", keylog=keylog)
        self.assertIn("TLS 1.3", result.note)
        texts = [text for _direction, text in result.events]
        self.assertTrue(any("GET /secret HTTP/1.1" in text for text in texts), texts)
        self.assertTrue(any("HTTP/1.1 200 OK" in text and "hello" in text for text in texts), texts)

        # 未提供密钥日志时给出明确提示
        no_key = follow_stream(flow, "ascii")
        self.assertIn("密钥日志", no_key.note)
        self.assertEqual(no_key.events, [])


if __name__ == "__main__":
    unittest.main()
