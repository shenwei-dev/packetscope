"""HTTP 流导出：HAR 1.2 文档与 curl 命令生成。"""
from __future__ import annotations

import base64
import json
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from .flows import Flow, HttpMessage, decode_http_body, parse_http_messages
from .privacy import SENSITIVE_HEADERS, redact_body, redact_headers, redact_text, redact_url

__all__ = ["pair_http_messages", "build_har", "save_har", "build_curl_commands", "flow_to_curl"]

_TEXT_MARKERS = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded")


def pair_http_messages(flow: Flow) -> List[Tuple[Optional[HttpMessage], Optional[HttpMessage]]]:
    """把同一流中的请求与响应按出现顺序配对（best-effort）。"""
    if flow.proto != "TCP":
        return []
    client_bytes = flow.reassemble(0)
    server_bytes = flow.reassemble(1)
    if not server_bytes and not client_bytes:
        return []
    if flow.app_protocol != "HTTP" and not server_bytes.startswith(b"HTTP/") and not client_bytes[:4] in (
        b"GET ", b"POST", b"PUT ", b"DELE", b"HEAD", b"OPTI", b"PATC", b"CONN", b"TRAC",
    ):
        return []
    requests = parse_http_messages(client_bytes, True) if client_bytes else []
    responses = parse_http_messages(server_bytes, False) if server_bytes else []
    pairs: List[Tuple[Optional[HttpMessage], Optional[HttpMessage]]] = []
    for index in range(max(len(requests), len(responses))):
        request = requests[index] if index < len(requests) else None
        response = responses[index] if index < len(responses) else None
        if request is not None or response is not None:
            pairs.append((request, response))
    return pairs


def _headers_size(start_line: str, headers: List[Tuple[str, str]]) -> int:
    return len(start_line) + 2 + sum(len(name) + 2 + len(value) + 2 for name, value in headers) + 2


def _parse_cookies(cookie_header: str) -> List[Dict[str, str]]:
    cookies: List[Dict[str, str]] = []
    for part in cookie_header.split(";"):
        if "=" in part:
            name, value = part.split("=", 1)
            cookies.append({"name": name.strip(), "value": value.strip()})
    return cookies


def _parse_set_cookies(values: List[str]) -> List[Dict[str, Any]]:
    cookies: List[Dict[str, Any]] = []
    for line in values:
        first = line.split(";", 1)[0]
        if "=" in first:
            name, value = first.split("=", 1)
            cookies.append({"name": name.strip(), "value": value.strip()})
    return cookies


def _split_start_line(start_line: str) -> List[str]:
    return start_line.split(" ", 2)


def _is_text_mime(mime: str) -> bool:
    return any(marker in mime for marker in _TEXT_MARKERS)


def _make_entry(flow: Flow, request: Optional[HttpMessage], response: Optional[HttpMessage], redact: bool) -> Dict[str, Any]:
    scheme = "https" if flow.server[1] in (443, 8443) else "http"
    method = "GET"
    uri = "/"
    request_version = "HTTP/1.1"
    request_headers: List[Tuple[str, str]] = []
    request_body = b""
    if request is not None:
        parts = _split_start_line(request.start_line)
        if len(parts) >= 3:
            method, uri, request_version = parts[0], parts[1], parts[2]
        elif len(parts) == 2:
            method, uri = parts[0], parts[1]
        request_headers = list(request.headers)
        request_body = request.body
    header_map = {name.lower(): value for name, value in request_headers}
    host_header = header_map.get("host") or (
        flow.server[0] if flow.server[1] in (80, 443) else f"{flow.server[0]}:{flow.server[1]}"
    )
    url = uri if uri.startswith(("http://", "https://")) else f"{scheme}://{host_header}{uri if uri.startswith('/') else '/' + uri}"
    har_request_headers = redact_headers(request_headers) if redact else request_headers
    if redact:
        url = redact_url(url)
    query_string = [
        {"name": name, "value": value}
        for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True)
    ]
    cookies = _parse_cookies(header_map.get("cookie", ""))
    if redact:
        cookies = [{"name": item["name"], "value": "***"} for item in cookies]

    post_data: Optional[Dict[str, Any]] = None
    if request_body:
        mime = header_map.get("content-type", "")
        raw_body = redact_body(request_body, mime) if redact else request_body
        try:
            text = raw_body.decode("utf-8")
            post_data = {"mimeType": mime, "text": text}
        except UnicodeDecodeError:
            post_data = {
                "mimeType": mime,
                "text": base64.b64encode(raw_body).decode("ascii"),
                "comment": "binary payload encoded as base64",
            }

    status = 0
    status_text = ""
    response_version = "HTTP/1.1"
    response_headers: List[Tuple[str, str]] = []
    response_body = b""
    response_msg: Optional[HttpMessage] = response
    if response is not None:
        parts = _split_start_line(response.start_line)
        response_version = parts[0] if parts else "HTTP/1.1"
        try:
            status = int(parts[1]) if len(parts) >= 2 else 0
        except ValueError:
            status = 0
        status_text = parts[2] if len(parts) >= 3 else ""
        response_headers = list(response.headers)
        response_body = response.body

    resp_map = {name.lower(): value for name, value in response_headers}
    mime = resp_map.get("content-type", "")
    encoding = resp_map.get("content-encoding", "")
    decoded = decode_http_body(response_body, encoding) if response_body else b""
    if redact and decoded:
        decoded = redact_body(decoded, mime)
    raw_response_headers = response_headers
    har_response_headers = redact_headers(raw_response_headers) if redact else raw_response_headers
    content: Dict[str, Any] = {"size": len(decoded), "mimeType": mime or "application/octet-stream"}
    if decoded:
        if _is_text_mime(mime) or not mime:
            try:
                content["text"] = decoded.decode("utf-8")
            except UnicodeDecodeError:
                content["text"] = base64.b64encode(decoded).decode("ascii")
                content["encoding"] = "base64"
        else:
            try:
                text = decoded.decode("utf-8")
                if sum(1 for ch in text[:512] if ch.isprintable() or ch in "\r\n\t") / max(len(text[:512]), 1) > 0.85:
                    content["text"] = text
                else:
                    raise UnicodeDecodeError("utf-8", b"", 0, 1, "binary")
            except UnicodeDecodeError:
                content["text"] = base64.b64encode(decoded).decode("ascii")
                content["encoding"] = "base64"

    cookies_out = _parse_set_cookies(resp_map.get("set-cookie", "").split("\n")) if "set-cookie" in resp_map else []
    if redact:
        cookies_out = [{"name": item["name"], "value": "***"} for item in cookies_out]

    duration_ms = round(flow.duration * 1000.0, 3)
    try:
        started = datetime.fromtimestamp(flow.first_ts).astimezone().isoformat(timespec="milliseconds")
    except (OSError, ValueError, OverflowError):
        started = datetime.now().astimezone().isoformat(timespec="milliseconds")
    entry = {
        "startedDateTime": started,
        "time": duration_ms,
        "request": {
            "method": method,
            "url": url,
            "httpVersion": request_version,
            "cookies": cookies,
            "headers": [{"name": name, "value": value} for name, value in har_request_headers],
            "queryString": query_string,
            "headersSize": _headers_size(f"{method} {uri} {request_version}", har_request_headers),
            "bodySize": len(request_body),
            "postData": post_data,
        },
        "response": {
            "status": status,
            "statusText": status_text,
            "httpVersion": response_version,
            "cookies": cookies_out,
            "headers": [{"name": name, "value": value} for name, value in har_response_headers],
            "content": content,
            "redirectURL": resp_map.get("location", ""),
            "headersSize": _headers_size(response.start_line if response_msg else "", har_response_headers),
            "bodySize": len(response_body),
        },
        "cache": {},
        "timings": {"blocked": -1, "dns": -1, "connect": -1, "send": 0, "wait": max(duration_ms, 0.0), "receive": 0},
        "serverIPAddress": flow.server[0],
        "connection": str(flow.stream_id),
    }
    if post_data is None:
        entry["request"]["postData"] = None
        entry["request"].pop("postData")
    return entry


def build_har(flows, redact: bool = False, creator_version: str = "0.2.0") -> Dict[str, Any]:
    """根据会话流构建 HAR 1.2 文档。"""
    entries: List[Dict[str, Any]] = []
    for flow in flows:
        for request, response in pair_http_messages(flow):
            entries.append(_make_entry(flow, request, response, redact))
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "PacketScope", "version": creator_version},
            "pages": [],
            "entries": entries,
        }
    }


def save_har(flows, path: str, redact: bool = False) -> int:
    har = build_har(flows, redact=redact)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(har, fh, ensure_ascii=False, indent=2)
    return len(har["log"]["entries"])


def _shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def build_curl_commands(flow: Flow, redact: bool = False) -> List[str]:
    """为流中的每个 HTTP 请求生成 curl 命令。"""
    commands: List[str] = []
    scheme = "https" if flow.server[1] in (443, 8443) else "http"
    for request, _response in pair_http_messages(flow):
        if request is None:
            continue
        parts = _split_start_line(request.start_line)
        if len(parts) < 2 or parts[0] not in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "CONNECT"):
            continue
        method, uri = parts[0], parts[1]
        header_map = {name.lower(): value for name, value in request.headers}
        host_header = header_map.get("host") or (
            flow.server[0] if flow.server[1] in (80, 443) else f"{flow.server[0]}:{flow.server[1]}"
        )
        url = uri if uri.startswith(("http://", "https://")) else f"{scheme}://{host_header}{uri if uri.startswith('/') else '/' + uri}"
        if redact:
            url = redact_url(url)
        pieces = ["curl"]
        if method not in ("GET", "HEAD"):
            pieces.extend(["-X", method])
        pieces.append(_shell_quote(url))
        for name, value in request.headers:
            if name.lower() in ("host", "content-length"):
                continue
            header_value = "***" if (redact and name.lower() in SENSITIVE_HEADERS) else value
            pieces.extend(["-H", _shell_quote(f"{name}: {header_value}")])
        if request.body:
            try:
                body_text = request.body.decode("utf-8")
            except UnicodeDecodeError:
                body_text = None
            if body_text is not None:
                if redact:
                    body_text = redact_text(body_text)
                pieces.extend(["--data-raw", _shell_quote(body_text)])
            else:
                pieces.extend(["--data-binary", _shell_quote(f"<二进制正文 {len(request.body)} 字节>")])
        commands.append(" ".join(pieces))
    return commands


def flow_to_curl(flow: Flow, index: int = 0, redact: bool = False) -> Optional[str]:
    commands = build_curl_commands(flow, redact=redact)
    if 0 <= index < len(commands):
        return commands[index]
    return commands[0] if commands else None
