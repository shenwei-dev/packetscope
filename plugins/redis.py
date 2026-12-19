"""示例插件：Redis RESP 协议解析（请求命令与简单回复）。

客户端请求（*N\\r\\n$len\\r\\n...）可在任意端口按内容识别；
回复（+ - : $）仅在 6379 端口上解析，避免与普通文本协议误判。
"""
from __future__ import annotations

from app.models import ExpertInfo, FieldNode
from app.plugins import PluginResult

NAME = "Redis"
FIELDS = {
    "redis.command": "str",
    "redis.args_count": "num",
    "redis.key": "str",
    "redis.reply_type": "str",
    "redis.value": "str",
}


def _read_line(data: bytes, pos: int) -> tuple[bytes, int]:
    idx = data.find(b"\r\n", pos)
    if idx == -1:
        raise ValueError("truncated line")
    return data[pos:idx], idx + 2


def _parse_request(data: bytes, base: int):
    pos = 0
    line, pos = _read_line(data, pos)
    if not line.startswith(b"*"):
        return None
    try:
        count = int(line[1:])
    except ValueError:
        return None
    if count < 1 or count > 1024:
        return None
    args = []
    offsets = []
    for _ in range(count):
        line, pos = _read_line(data, pos)
        if not line.startswith(b"$"):
            return None
        try:
            length = int(line[1:])
        except ValueError:
            return None
        if length < 0 or length > 1024 * 1024 or pos + length + 2 > len(data):
            return None
        if data[pos + length:pos + length + 2] != b"\r\n":
            return None
        args.append(data[pos:pos + length])
        offsets.append((base + pos, length))
        pos += length + 2
    if pos != len(data):
        return None
    return args, offsets


def _parse_reply(data: bytes):
    if not data:
        return None
    prefix = data[:1]
    if prefix in (b"+", b"-", b":"):
        try:
            line, pos = _read_line(data, 0)
        except ValueError:
            return None
        if pos != len(data):
            return None
        text = line[1:].decode("utf-8", "replace")
        if prefix == b"+":
            return "simple_string", f"Simple reply: {text}", text, -1, 0
        if prefix == b"-":
            return "error", f"Error reply: {text}", text, -1, 0
        return "integer", f"Integer reply: {text}", text, -1, 0
    if prefix == b"$":
        try:
            line, pos = _read_line(data, 0)
        except ValueError:
            return None
        try:
            length = int(line[1:])
        except ValueError:
            return None
        if length == -1:
            return ("bulk_string", "Nil reply", "", -1, 0) if pos == len(data) else None
        if length < 0 or pos + length + 2 != len(data):
            return None
        if data[pos + length:pos + length + 2] != b"\r\n":
            return None
        text = data[pos:pos + length].decode("utf-8", "replace")
        preview = text if len(text) <= 80 else text[:77] + "..."
        return "bulk_string", f'Bulk reply: "{preview}"', preview, pos, length
    return None


def analyze(payload: bytes, context: dict):
    if not payload:
        return None
    base = int(context.get("offset", 0) or 0)
    ports = (context.get("sport"), context.get("dport"))

    if payload.startswith(b"*"):
        try:
            parsed = _parse_request(payload, base)
        except Exception:
            parsed = None
        if parsed is not None:
            args, offsets = parsed
            command = args[0].decode("utf-8", "replace")
            text_args = [item.decode("utf-8", "replace") for item in args[1:]]
            info = " ".join([command] + text_args)
            if len(info) > 160:
                info = info[:157] + "..."
            nodes = [FieldNode("Command", command, offsets[0][0], offsets[0][1])]
            for index, (arg, (off, length)) in enumerate(zip(text_args, offsets[1:]), start=1):
                nodes.append(FieldNode(f"Argument {index}", arg, off, length))
            fields = {"redis.command": command, "redis.args_count": len(text_args)}
            if text_args:
                fields["redis.key"] = text_args[0]
            return PluginResult(protocol="Redis", info=info, fields=fields, nodes=nodes)

    if 6379 in ports:
        try:
            reply = _parse_reply(payload)
        except Exception:
            reply = None
        if reply is not None:
            rtype, info, preview, off, length = reply
            nodes = [FieldNode("Reply Type", rtype, base, 1)]
            if length:
                nodes.append(FieldNode("Content", preview, base + off, length))
            expert = []
            if rtype == "error":
                expert.append(ExpertInfo("Warning", f"Redis 错误回复：{preview[:80]}"))
            fields = {"redis.reply_type": rtype}
            if rtype == "bulk_string" and preview:
                fields["redis.value"] = preview
            return PluginResult(protocol="Redis", info=info[:160], fields=fields, nodes=nodes, expert=expert)
    return None
