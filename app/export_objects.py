"""HTTP 对象（响应正文）提取与导出。"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Iterable, List, Optional
from urllib.parse import unquote, urlparse

from .flows import Flow, decode_http_body, parse_http_messages

_MIME_EXT = {
    "text/html": ".html",
    "application/xhtml+xml": ".html",
    "text/css": ".css",
    "text/plain": ".txt",
    "text/javascript": ".js",
    "application/javascript": ".js",
    "application/json": ".json",
    "application/xml": ".xml",
    "text/xml": ".xml",
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/gif": ".gif",
    "image/webp": ".webp",
    "image/svg+xml": ".svg",
    "image/x-icon": ".ico",
    "application/pdf": ".pdf",
    "application/zip": ".zip",
    "application/octet-stream": ".bin",
    "font/woff2": ".woff2",
    "application/wasm": ".wasm",
}


@dataclass(slots=True)
class HttpObject:
    """一个 HTTP 响应正文对象。"""

    stream: int
    host: str
    uri: str
    content_type: str
    size: int
    body: bytes
    complete: bool = True
    filename: str = ""
    status_code: int = 0


def _safe_component(text: str, fallback: str = "") -> str:
    name = unquote(text or "").strip()
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name)
    name = name.strip("._-")
    if not name:
        return fallback
    return name[:100]


def _filename_from_uri(uri: str) -> str:
    try:
        path = urlparse(uri).path
    except Exception:
        path = uri
    base = path.rstrip("/").rsplit("/", 1)[-1]
    return _safe_component(base, "") if base else ""


def _filename_from_disposition(value: Optional[str]) -> str:
    if not value:
        return ""
    match = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', value, re.IGNORECASE)
    if not match:
        return ""
    return _safe_component(match.group(1), "")


def extract_http_objects(flows: Iterable[Flow]) -> List[HttpObject]:
    """从 TCP 流中提取所有 HTTP 响应正文对象（支持 chunked / gzip 解码）。"""
    objects: List[HttpObject] = []
    for flow in flows:
        if flow.proto != "TCP":
            continue
        client_bytes = flow.reassemble(0)
        server_bytes = flow.reassemble(1)
        if not server_bytes:
            continue
        if flow.app_protocol != "HTTP" and not server_bytes.startswith(b"HTTP/"):
            continue
        requests = parse_http_messages(client_bytes, True) if client_bytes else []
        responses = parse_http_messages(server_bytes, False) if server_bytes else []
        for index, response in enumerate(responses):
            if not response.body:
                continue
            content_type = (response.header("content-type") or "").split(";")[0].strip().lower()
            encoding = response.header("content-encoding") or ""
            body = decode_http_body(response.body, encoding)
            request = requests[index] if index < len(requests) else None
            uri = ""
            host = ""
            if request is not None:
                parts = request.start_line.split(" ", 2)
                uri = parts[1] if len(parts) >= 2 else ""
                host = request.header("host") or ""
            base = (
                _filename_from_disposition(response.header("content-disposition"))
                or _filename_from_uri(uri)
                or f"object_{flow.stream_id}_{index + 1}"
            )
            ext = _MIME_EXT.get(content_type, "")
            if ext and "." not in base:
                base += ext
            status_code = 0
            parts = response.start_line.split(" ", 2)
            if response.start_line.startswith("HTTP/") and len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])
            filename = f"stream{flow.stream_id}_{index + 1}_{base}"
            objects.append(
                HttpObject(
                    stream=flow.stream_id,
                    host=host,
                    uri=uri,
                    content_type=content_type,
                    size=len(body),
                    body=body,
                    complete=response.complete,
                    filename=filename,
                    status_code=status_code,
                )
            )
    return objects


def save_http_objects(objects: Iterable[HttpObject], directory: str) -> List[str]:
    """把对象正文写入目录；文件名会做安全化与去重处理，返回保存路径列表。"""
    os.makedirs(directory, exist_ok=True)
    used: set[str] = set()
    saved: List[str] = []
    for obj in objects:
        name = _safe_component(obj.filename or f"object_{obj.stream}", "object.bin")
        root, ext = os.path.splitext(name)
        candidate = name
        counter = 1
        while candidate.lower() in used or os.path.exists(os.path.join(directory, candidate)):
            candidate = f"{root}_{counter}{ext}"
            counter += 1
        used.add(candidate.lower())
        path = os.path.join(directory, candidate)
        with open(path, "wb") as fh:
            fh.write(obj.body)
        saved.append(path)
    return saved
