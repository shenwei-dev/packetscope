"""基于 NSS SSLKEYLOGFILE 的 TLS 1.2 / TLS 1.3 流量解密。

支持：
- TLS 1.2：AES-GCM（SHA256/SHA384）、AES-CBC（SHA/SHA256/SHA384）、ChaCha20-Poly1305
- TLS 1.3：AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305（握手密钥与应用流量密钥）
- 密钥日志格式：CLIENT_RANDOM / *_TRAFFIC_SECRET* 等 NSS Key Log 标准格式

解密输入为已按 TCP 序号重组的两个方向字节流（client→server、server→client），
因此在 TCP 分段/乱序场景下也能正确还原 TLS 记录。
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

try:  # cryptography 为可选依赖：缺失时模块仍可导入并给出明确原因
    from cryptography.hazmat.primitives.ciphers import algorithms, modes, Cipher
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.exceptions import InvalidTag

    _CRYPTO_OK = True
    _CRYPTO_ERROR = ""
except Exception as exc:  # pragma: no cover - 取决于运行环境
    _CRYPTO_OK = False
    _CRYPTO_ERROR = str(exc)

__all__ = [
    "KeyLog",
    "TlsDecryptResult",
    "load_keylog",
    "parse_keylog",
    "decrypt_tls_streams",
    "decrypt_tls_flow",
]


@dataclass
class KeyLog:
    """解析后的 SSLKEYLOGFILE 内容。"""

    master: Dict[str, bytes] = field(default_factory=dict)  # CLIENT_RANDOM: cr_hex(lower) -> master secret
    tls13: Dict[str, Dict[str, bytes]] = field(default_factory=dict)  # cr_hex -> {label: secret}

    @property
    def count(self) -> int:
        return len(self.master) + sum(len(v) for v in self.tls13.values())

    def merge(self, other: "KeyLog") -> None:
        self.master.update(other.master)
        for cr, secrets in other.tls13.items():
            self.tls13.setdefault(cr, {}).update(secrets)

    def secret13(self, client_random_hex: str, label: str) -> Optional[bytes]:
        return self.tls13.get(client_random_hex.lower(), {}).get(label.upper())


def parse_keylog(text: str) -> KeyLog:
    """解析 NSS SSLKEYLOGFILE 文本。"""
    keylog = KeyLog()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 3:
            continue
        label, client_random, secret_hex = parts[0].upper(), parts[1].lower(), parts[2]
        try:
            secret = bytes.fromhex(secret_hex)
            bytes.fromhex(client_random)
        except ValueError:
            continue
        if label == "CLIENT_RANDOM":
            keylog.master[client_random] = secret
        elif label.endswith("_SECRET") or label.endswith("_SECRET_0"):
            keylog.tls13.setdefault(client_random, {})[label] = secret
    return keylog


def load_keylog(path: str) -> KeyLog:
    """读取密钥日志文件（UTF-8 / ASCII）。"""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return parse_keylog(fh.read())


@dataclass
class TlsDecryptResult:
    success: bool = False
    reason: str = ""
    version: str = ""
    cipher_suite: int = 0
    client_plaintext: bytes = b""
    server_plaintext: bytes = b""
    records_decrypted: int = 0
    records_failed: int = 0

    @property
    def plaintext(self) -> bytes:
        return self.client_plaintext + self.server_plaintext


@dataclass(slots=True)
class _TlsRecord:
    content_type: int
    version: bytes
    body: bytes
    header: bytes
    complete: bool = True


@dataclass(slots=True)
class _Suite:
    mode: str  # gcm / cbc / chacha
    key_len: int
    fixed_iv_len: int
    mac_len: int
    hash: str  # sha256 / sha384 / sha1


_SUITES: Dict[int, _Suite] = {
    0x009C: _Suite("gcm", 16, 4, 0, "sha256"),
    0x009D: _Suite("gcm", 32, 4, 0, "sha384"),
    0x002F: _Suite("cbc", 16, 0, 20, "sha1"),
    0x0035: _Suite("cbc", 32, 0, 20, "sha1"),
    0x003C: _Suite("cbc", 16, 0, 32, "sha256"),
    0x003D: _Suite("cbc", 32, 0, 32, "sha256"),
    0xC009: _Suite("cbc", 16, 0, 20, "sha1"),
    0xC00A: _Suite("cbc", 32, 0, 20, "sha1"),
    0xC013: _Suite("cbc", 16, 0, 20, "sha1"),
    0xC014: _Suite("cbc", 32, 0, 20, "sha1"),
    0xC023: _Suite("cbc", 16, 0, 32, "sha256"),
    0xC024: _Suite("cbc", 32, 0, 48, "sha384"),
    0xC027: _Suite("cbc", 16, 0, 32, "sha256"),
    0xC028: _Suite("cbc", 32, 0, 48, "sha384"),
    0xC02B: _Suite("gcm", 16, 4, 0, "sha256"),
    0xC02C: _Suite("gcm", 32, 4, 0, "sha384"),
    0xC02F: _Suite("gcm", 16, 4, 0, "sha256"),
    0xC030: _Suite("gcm", 32, 4, 0, "sha384"),
    0xCCA8: _Suite("chacha", 32, 12, 0, "sha256"),
    0xCCA9: _Suite("chacha", 32, 12, 0, "sha256"),
}

_TLS13_SUITES: Dict[int, Tuple[int, str, str]] = {
    0x1301: (16, "sha256", "gcm"),
    0x1302: (32, "sha384", "gcm"),
    0x1303: (32, "sha256", "chacha"),
}


# ----------------------------------------------------------------------
# 基础工具
# ----------------------------------------------------------------------
def _digest(name: str):
    return {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha1": hashlib.sha1}[name]


def _tls12_prf(hash_name: str, secret: bytes, label: bytes, seed: bytes, length: int) -> bytes:
    digest = _digest(hash_name)
    seed_full = label + seed
    result = bytearray()
    a = seed_full
    while len(result) < length:
        a = hmac.new(secret, a, digest).digest()
        result.extend(hmac.new(secret, a + seed_full, digest).digest())
    return bytes(result[:length])


def _hkdf_expand(hash_name: str, prk: bytes, info: bytes, length: int) -> bytes:
    digest = _digest(hash_name)
    output = bytearray()
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes([counter]), digest).digest()
        output.extend(block)
        counter += 1
    return bytes(output[:length])


def _hkdf_expand_label(hash_name: str, secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    info = (
        length.to_bytes(2, "big")
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    return _hkdf_expand(hash_name, secret, info, length)


def _xor_nonce(iv: bytes, seq: int) -> bytes:
    nonce = bytearray(iv)
    seq_bytes = seq.to_bytes(8, "big")
    offset = len(nonce) - 8
    for i in range(8):
        nonce[offset + i] ^= seq_bytes[i]
    return bytes(nonce)


def _aead_open(mode: str, key: bytes, nonce: bytes, data: bytes, aad: bytes) -> bytes:
    if mode == "gcm":
        return AESGCM(key).decrypt(nonce, data, aad)
    if mode == "chacha":
        return ChaCha20Poly1305(key).decrypt(nonce, data, aad)
    raise ValueError("unsupported aead mode")


def parse_tls_records(data: bytes) -> List[_TlsRecord]:
    """从字节流中解析连续的 TLS 记录。"""
    records: List[_TlsRecord] = []
    pos = 0
    total = len(data)
    while pos + 5 <= total:
        ctype = data[pos]
        version = data[pos + 1:pos + 3]
        if ctype not in (20, 21, 22, 23, 24) or version[0] != 3:
            break
        length = int.from_bytes(data[pos + 3:pos + 5], "big")
        if length > 18 * 1024 * 1024:
            break
        body = data[pos + 5:pos + 5 + length]
        complete = len(body) == length
        records.append(_TlsRecord(ctype, version, body, data[pos:pos + 5], complete))
        pos += 5 + length
        if not complete:
            break
    return records


def _handshake_messages(data: bytes) -> List[Tuple[int, bytes]]:
    messages: List[Tuple[int, bytes]] = []
    pos = 0
    total = len(data)
    while pos + 4 <= total:
        htype = data[pos]
        length = int.from_bytes(data[pos + 1:pos + 4], "big")
        if pos + 4 + length > total:
            break
        messages.append((htype, data[pos + 4:pos + 4 + length]))
        pos += 4 + length
    return messages


def _plain_handshake_messages(records: List[_TlsRecord]) -> List[Tuple[int, bytes]]:
    """收集首个非明文握手记录之前的握手消息（明文阶段）。"""
    buffer = bytearray()
    for record in records:
        if record.content_type != 22:
            break
        buffer.extend(record.body)
    return _handshake_messages(bytes(buffer))


def _parse_server_hello(body: bytes) -> Dict[str, object]:
    if len(body) < 38:
        raise ValueError("ServerHello 过短")
    legacy_version = int.from_bytes(body[0:2], "big")
    random_bytes = body[2:34]
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 3 > len(body):
        raise ValueError("ServerHello 不完整")
    cipher = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    pos += 1  # compression
    selected_version = legacy_version
    encrypt_then_mac = False
    if pos + 2 <= len(body):
        ext_total = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        end = min(pos + ext_total, len(body))
        while pos + 4 <= end:
            ext_type = int.from_bytes(body[pos:pos + 2], "big")
            ext_len = int.from_bytes(body[pos + 2:pos + 4], "big")
            ext_off = pos + 4
            if ext_off + ext_len > len(body):
                break
            if ext_type == 43 and ext_len >= 2:
                selected_version = int.from_bytes(body[ext_off:ext_off + 2], "big")
            elif ext_type == 22:
                encrypt_then_mac = True
            pos = ext_off + ext_len
    return {
        "version": legacy_version,
        "random": random_bytes,
        "cipher": cipher,
        "selected_version": selected_version,
        "encrypt_then_mac": encrypt_then_mac,
    }


def _extract_random(messages: List[Tuple[int, bytes]], hs_type: int) -> Optional[bytes]:
    for mtype, body in messages:
        if mtype == hs_type and len(body) >= 34:
            return body[2:34]
    return None


# ----------------------------------------------------------------------
# TLS 1.3
# ----------------------------------------------------------------------
class _HandshakeAccumulator:
    """跟踪已解密的 TLS 1.3 握手消息，判断是否已收到 Finished。"""

    def __init__(self) -> None:
        self._buffer = bytearray()
        self.finished = False
        self.seen_types: List[int] = []

    def feed(self, data: bytes) -> None:
        self._buffer.extend(data)
        while len(self._buffer) >= 4:
            mtype = self._buffer[0]
            length = int.from_bytes(self._buffer[1:4], "big")
            if len(self._buffer) < 4 + length:
                break
            del self._buffer[:4 + length]
            self.seen_types.append(mtype)
            if mtype == 20:  # Finished
                self.finished = True


@dataclass
class _Direction13:
    plaintext: bytearray = field(default_factory=bytearray)
    decrypted: int = 0
    failed: int = 0
    error: str = ""


def _decrypt_tls13_direction(
    records: List[_TlsRecord], keylog: KeyLog, client_random_hex: str,
    hs_label: str, app_label: str, hash_name: str, key_len: int, mode: str,
) -> _Direction13:
    result = _Direction13()
    hs_secret = keylog.secret13(client_random_hex, hs_label)
    app_secret = keylog.secret13(client_random_hex, app_label)
    if app_secret is None and hs_secret is None:
        result.error = f"密钥日志缺少 {hs_label} / {app_label}"
        return result

    hs_key = hs_iv = None
    if hs_secret is not None:
        hs_key = _hkdf_expand_label(hash_name, hs_secret, b"key", b"", key_len)
        hs_iv = _hkdf_expand_label(hash_name, hs_secret, b"iv", b"", 12)
    app_key = app_iv = None
    if app_secret is not None:
        app_key = _hkdf_expand_label(hash_name, app_secret, b"key", b"", key_len)
        app_iv = _hkdf_expand_label(hash_name, app_secret, b"iv", b"", 12)

    phase = "handshake" if hs_secret is not None else "app"
    hs_seq = 0
    app_seq = 0
    accumulator = _HandshakeAccumulator()

    for record in records:
        if not record.complete:
            break
        if record.content_type in (20, 22, 21, 24):
            # 明文握手记录（ClientHello / ServerHello）与 CCS 不参与加密计数
            continue
        if record.content_type != 23:
            continue
        if phase == "handshake":
            assert hs_key is not None and hs_iv is not None
            try:
                nonce = _xor_nonce(hs_iv, hs_seq)
                plain = _aead_open(mode, hs_key, nonce, record.body, record.header)
            except Exception:
                result.failed += 1
                # 握手密钥失败时尝试切换到应用密钥（可能捕获缺失了握手密文记录）
                phase = "app"
                continue
            hs_seq += 1
            result.decrypted += 1
            idx = len(plain) - 1
            while idx >= 0 and plain[idx] == 0:
                idx -= 1
            if idx < 0:
                continue
            inner_type = plain[idx]
            inner = plain[:idx]
            if inner_type == 22:
                accumulator.feed(inner)
            if accumulator.finished:
                phase = "app"
                app_seq = 0
            continue

        # application traffic phase
        if app_key is None or app_iv is None:
            result.error = f"密钥日志缺少 {app_label}"
            break
        try:
            nonce = _xor_nonce(app_iv, app_seq)
            plain = _aead_open(mode, app_key, nonce, record.body, record.header)
        except Exception:
            result.failed += 1
            app_seq += 1
            continue
        app_seq += 1
        result.decrypted += 1
        idx = len(plain) - 1
        while idx >= 0 and plain[idx] == 0:
            idx -= 1
        if idx < 0:
            continue
        inner_type = plain[idx]
        inner = plain[:idx]
        if inner_type == 23:
            result.plaintext.extend(inner)
        # 21 Alert / 22 KeyUpdate 等忽略正文
    return result


def _decrypt_tls13(
    client_records: List[_TlsRecord], server_records: List[_TlsRecord],
    keylog: KeyLog, client_random: bytes, cipher: int, selected_version: int,
) -> TlsDecryptResult:
    suite = _TLS13_SUITES.get(cipher)
    if suite is None:
        return TlsDecryptResult(reason=f"不支持的 TLS 1.3 密码套件 0x{cipher:04x}")
    key_len, hash_name, mode = suite
    cr_hex = client_random.hex()
    client_res = _decrypt_tls13_direction(
        client_records, keylog, cr_hex,
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", hash_name, key_len, mode,
    )
    server_res = _decrypt_tls13_direction(
        server_records, keylog, cr_hex,
        "SERVER_HANDSHAKE_TRAFFIC_SECRET", "SERVER_TRAFFIC_SECRET_0", hash_name, key_len, mode,
    )
    result = TlsDecryptResult(
        version="TLS 1.3",
        cipher_suite=cipher,
        client_plaintext=bytes(client_res.plaintext),
        server_plaintext=bytes(server_res.plaintext),
        records_decrypted=client_res.decrypted + server_res.decrypted,
        records_failed=client_res.failed + server_res.failed,
    )
    errors = [e for e in (client_res.error, server_res.error) if e]
    if errors and not result.plaintext:
        result.reason = errors[0]
        return result
    if result.records_decrypted == 0 and result.plaintext == b"":
        result.reason = "未能解密任何 TLS 1.3 记录（密钥不匹配或抓包不完整）"
        return result
    result.success = True
    return result


# ----------------------------------------------------------------------
# TLS 1.2
# ----------------------------------------------------------------------
def _decrypt_tls12_record(
    record: _TlsRecord, suite: _Suite, key: bytes, mac_key: bytes, fixed_iv: bytes, seq: int,
    encrypt_then_mac: bool = False,
) -> bytes:
    if not record.complete:
        raise ValueError("记录不完整")
    version = record.version
    seq_bytes = seq.to_bytes(8, "big")
    if suite.mode in ("gcm", "chacha"):
        if suite.mode == "gcm":
            if len(record.body) < 8 + 16:
                raise ValueError("GCM 记录过短")
            explicit = record.body[:8]
            data = record.body[8:]
            nonce = fixed_iv + explicit
            plain_len = len(data) - 16
        else:
            data = record.body
            nonce = _xor_nonce(fixed_iv, seq)
            plain_len = len(data) - 16
        aad = seq_bytes + bytes([record.content_type]) + version + plain_len.to_bytes(2, "big")
        return _aead_open(suite.mode, key, nonce, data, aad)

    if suite.mode == "cbc":
        if record.version < b"\x03\x02":
            raise ValueError("暂不支持 TLS 1.0 隐式 IV")
        if encrypt_then_mac:
            # RFC 7366：IV + 密文（含 padding）+ 外部 MAC
            if len(record.body) < 16 + 16 + suite.mac_len:
                raise ValueError("EtM CBC 记录过短")
            fragment = record.body[:-suite.mac_len]
            mac = record.body[-suite.mac_len:]
            explicit_iv = fragment[:16]
            ciphertext = fragment[16:]
            if len(ciphertext) == 0 or len(ciphertext) % 16:
                raise ValueError("CBC 密文长度非法")
            mac_input = (
                seq_bytes + bytes([record.content_type]) + version
                + len(fragment).to_bytes(2, "big") + fragment
            )
            expected = hmac.new(mac_key, mac_input, _digest(suite.hash)).digest()[:suite.mac_len]
            if not hmac.compare_digest(expected, mac):
                raise ValueError("EtM MAC 校验失败")
            decryptor = Cipher(algorithms.AES(key), modes.CBC(explicit_iv)).decryptor()
            padded = decryptor.update(ciphertext) + decryptor.finalize()
            pad_len = padded[-1]
            if pad_len > 15 or pad_len + 1 > len(padded):
                raise ValueError("CBC padding 非法")
            if any(b != pad_len for b in padded[-pad_len:]):
                raise ValueError("CBC padding 不一致")
            # padding_length 字段本身占 1 字节
            return padded[:-(pad_len + 1)]

        if len(record.body) < 16 + 16:
            raise ValueError("CBC 记录过短")
        explicit_iv = record.body[:16]
        ciphertext = record.body[16:]
        if len(ciphertext) == 0 or len(ciphertext) % 16:
            raise ValueError("CBC 密文长度非法")
        decryptor = Cipher(algorithms.AES(key), modes.CBC(explicit_iv)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        pad_len = padded[-1]
        if pad_len > 15 or pad_len + 1 > len(padded):
            raise ValueError("CBC padding 非法")
        if any(b != pad_len for b in padded[-pad_len:]):
            raise ValueError("CBC padding 不一致")
        content = padded[:-(pad_len + 1)]
        if len(content) < suite.mac_len:
            raise ValueError("CBC 内容过短")
        plaintext = content[:-suite.mac_len]
        mac = content[-suite.mac_len:]
        mac_input = (
            seq_bytes + bytes([record.content_type]) + version
            + len(plaintext).to_bytes(2, "big") + plaintext
        )
        expected = hmac.new(mac_key, mac_input, _digest(suite.hash)).digest()[:suite.mac_len]
        if not hmac.compare_digest(expected, mac):
            raise ValueError("CBC MAC 校验失败")
        return plaintext
    raise ValueError("不支持的加密模式")


@dataclass
class _Direction12:
    plaintext: bytearray = field(default_factory=bytearray)
    decrypted: int = 0
    failed: int = 0


def _decrypt_tls12_direction(
    records: List[_TlsRecord], suite: _Suite, key: bytes, mac_key: bytes, fixed_iv: bytes,
    encrypt_then_mac: bool = False,
) -> _Direction12:
    result = _Direction12()
    seen_ccs = False
    seq = 0
    for record in records:
        if not seen_ccs:
            if record.content_type == 20:  # ChangeCipherSpec
                seen_ccs = True
                seq = 0
            continue
        if record.content_type == 20:
            continue
        if record.content_type == 23:
            try:
                plain = _decrypt_tls12_record(
                    record, suite, key, mac_key, fixed_iv, seq, encrypt_then_mac=encrypt_then_mac
                )
                result.plaintext.extend(plain)
                result.decrypted += 1
            except Exception:
                result.failed += 1
        # 加密后的握手 Finished / Alert 等同样消耗序号
        seq += 1
    return result


def _decrypt_tls12(
    client_records: List[_TlsRecord], server_records: List[_TlsRecord],
    keylog: KeyLog, client_random: bytes, server_random: bytes, cipher: int,
    encrypt_then_mac: bool = False,
) -> TlsDecryptResult:
    suite = _SUITES.get(cipher)
    if suite is None:
        return TlsDecryptResult(reason=f"不支持的 TLS 1.2 密码套件 0x{cipher:04x}")
    cr_hex = client_random.hex()
    master = keylog.master.get(cr_hex)
    if master is None:
        return TlsDecryptResult(reason="密钥日志中缺少该会话的 CLIENT_RANDOM 主密钥")
    key_block_len = 2 * suite.mac_len + 2 * suite.key_len + 2 * suite.fixed_iv_len
    key_block = _tls12_prf(suite.hash, master, b"key expansion", server_random + client_random, key_block_len)
    pos = 0
    client_mac = key_block[pos:pos + suite.mac_len]
    pos += suite.mac_len
    server_mac = key_block[pos:pos + suite.mac_len]
    pos += suite.mac_len
    client_key = key_block[pos:pos + suite.key_len]
    pos += suite.key_len
    server_key = key_block[pos:pos + suite.key_len]
    pos += suite.key_len
    client_iv = key_block[pos:pos + suite.fixed_iv_len]
    pos += suite.fixed_iv_len
    server_iv = key_block[pos:pos + suite.fixed_iv_len]

    client_res = _decrypt_tls12_direction(client_records, suite, client_key, client_mac, client_iv, encrypt_then_mac)
    server_res = _decrypt_tls12_direction(server_records, suite, server_key, server_mac, server_iv, encrypt_then_mac)
    result = TlsDecryptResult(
        version="TLS 1.2",
        cipher_suite=cipher,
        client_plaintext=bytes(client_res.plaintext),
        server_plaintext=bytes(server_res.plaintext),
        records_decrypted=client_res.decrypted + server_res.decrypted,
        records_failed=client_res.failed + server_res.failed,
    )
    if result.records_decrypted == 0:
        reason = "未能解密任何 TLS 1.2 应用数据记录"
        if result.records_failed:
            reason += "（密钥不匹配或抓包不完整）"
        else:
            reason += "（未找到 ChangeCipherSpec 之后的加密记录）"
        result.reason = reason
        return result
    result.success = True
    return result


# ----------------------------------------------------------------------
# 对外入口
# ----------------------------------------------------------------------
def decrypt_tls_streams(client_stream: bytes, server_stream: bytes, keylog: KeyLog) -> TlsDecryptResult:
    """解密两个方向的 TLS 字节流（已按 TCP 序号重组）。"""
    if not _CRYPTO_OK:
        return TlsDecryptResult(reason=f"缺少 cryptography 依赖，无法解密：{_CRYPTO_ERROR}")
    if not keylog or keylog.count == 0:
        return TlsDecryptResult(reason="密钥日志为空")
    client_records = parse_tls_records(client_stream)
    server_records = parse_tls_records(server_stream)
    if not client_records and not server_records:
        return TlsDecryptResult(reason="未找到 TLS 记录")

    client_msgs = _plain_handshake_messages(client_records)
    server_msgs = _plain_handshake_messages(server_records)
    client_random = _extract_random(client_msgs, 1)
    if client_random is None:
        return TlsDecryptResult(reason="未找到 ClientHello，无法提取 client_random（可能缺少握手阶段）")
    server_hello_body = next((body for mtype, body in server_msgs if mtype == 2), None)
    if server_hello_body is None:
        return TlsDecryptResult(reason="未找到 ServerHello（可能缺少握手阶段）")
    try:
        server_hello = _parse_server_hello(server_hello_body)
    except ValueError as exc:
        return TlsDecryptResult(reason=f"ServerHello 解析失败：{exc}")
    server_random = server_hello["random"]
    cipher = int(server_hello["cipher"])
    selected_version = int(server_hello["selected_version"])
    assert isinstance(server_random, (bytes, bytearray))
    assert isinstance(cipher, int) and isinstance(selected_version, int)

    if selected_version == 0x0304 or cipher in _TLS13_SUITES:
        return _decrypt_tls13(client_records, server_records, keylog, client_random, cipher, selected_version)
    etm = bool(server_hello.get("encrypt_then_mac", False))
    if client_random.hex() in keylog.master:
        return _decrypt_tls12(
            client_records, server_records, keylog, client_random, bytes(server_random), cipher, encrypt_then_mac=etm
        )
    if client_random.hex() in keylog.tls13:
        return _decrypt_tls13(client_records, server_records, keylog, client_random, cipher, selected_version)
    return TlsDecryptResult(
        version=f"TLS(0x{selected_version:04x})",
        cipher_suite=cipher,
        reason="密钥日志中没有与该 ClientHello 匹配的密钥",
    )


def decrypt_tls_flow(flow, keylog: KeyLog) -> TlsDecryptResult:
    """解密一个已重组的 TCP 流（Flow）。"""
    if flow.proto != "TCP":
        return TlsDecryptResult(reason="仅支持 TCP 上的 TLS")
    client_stream = flow.reassemble(0)
    server_stream = flow.reassemble(1)
    return decrypt_tls_streams(client_stream, server_stream, keylog)
