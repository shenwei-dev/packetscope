"""敏感信息脱敏工具：HTTP 头部、查询参数、JSON 字段与文本正文掩码。"""
from __future__ import annotations

import re
from typing import List, Tuple

__all__ = [
    "SENSITIVE_HEADERS",
    "redact_headers",
    "redact_text",
    "redact_headers_text",
    "redact_body",
    "redact_url",
]

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
}

_HEADER_RE = re.compile(
    r"(?im)^((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)\s*:\s*)(.+)$"
)
_QUERY_RE = re.compile(
    r"(?i)([?&](?:access_token|token|password|passwd|pwd|secret|api_key|apikey|session|sessionid|auth)=)([^&\s\"']+)"
)
_JSON_RE = re.compile(
    r'(?i)("(?:password|passwd|pwd|token|access_token|refresh_token|secret|api_key|apikey|authorization|cookie|session_id)"\s*:\s*)"([^"]*)"'
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9\-._~+/]{6,}=*)")


def redact_headers(headers: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """把敏感 HTTP 头的值替换为 ***。"""
    return [
        (name, "***" if name.lower() in SENSITIVE_HEADERS else value)
        for name, value in headers
    ]


def redact_headers_text(text: str) -> str:
    """对原始 HTTP 文本中的敏感头部行做掩码（保留行首字段名）。"""
    return _HEADER_RE.sub(lambda match: match.group(1) + "***", text)


def redact_text(text: str) -> str:
    """通用文本脱敏：敏感 HTTP 头、URL 查询参数、JSON 敏感字段、Bearer/Basic 凭据。"""
    if not text:
        return text
    redacted = _HEADER_RE.sub(lambda match: match.group(1) + "***", text)
    redacted = _QUERY_RE.sub(lambda match: match.group(1) + "***", redacted)
    redacted = _JSON_RE.sub(lambda match: match.group(1) + '"***"', redacted)
    redacted = _BEARER_RE.sub(lambda match: match.group(1) + " ***", redacted)
    return redacted


def redact_body(body: bytes, content_type: str = "") -> bytes:
    """对文本/JSON/表单类正文脱敏；二进制正文保持不变。"""
    if not body:
        return body
    ctype = (content_type or "").lower()
    if ctype and not any(
        marker in ctype
        for marker in ("json", "text", "xml", "javascript", "x-www-form-urlencoded")
    ):
        return body
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return body
    redacted = redact_text(text)
    return redacted.encode("utf-8") if redacted != text else body


def redact_url(url: str) -> str:
    return _QUERY_RE.sub(lambda match: match.group(1) + "***", url)
