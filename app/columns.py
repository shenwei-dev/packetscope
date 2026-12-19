"""自定义数据包列配置与持久化。"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, List, Optional

from .models import PacketRecord

BUILTIN_FIELDS = ("number", "time", "source", "destination", "protocol", "length", "info")


@dataclass
class ColumnSpec:
    title: str
    field: str
    width: int = 120
    visible: bool = True


DEFAULT_COLUMNS = (
    ColumnSpec("#", "number", 52),
    ColumnSpec("时间", "time", 88),
    ColumnSpec("源地址", "source", 140),
    ColumnSpec("目的地址", "destination", 140),
    ColumnSpec("协议", "protocol", 68),
    ColumnSpec("长度", "length", 56),
    ColumnSpec("摘要", "info", 300),
)


def default_columns() -> List[ColumnSpec]:
    return [ColumnSpec(col.title, col.field, col.width, col.visible) for col in DEFAULT_COLUMNS]


def format_field_value(raw: Any) -> str:
    """把任意显示过滤器字段值格式化为列文本。"""
    if raw is None:
        return ""
    if isinstance(raw, (list, tuple, set, frozenset)):
        return ", ".join(str(item) for item in raw)
    if isinstance(raw, bool):
        return "1" if raw else "0"
    if isinstance(raw, float):
        return f"{raw:.6g}"
    return str(raw)


def column_value(record: PacketRecord, field: str, time_text: str = "") -> str:
    """按列字段名取出单元格文本：支持内置列与任意显示过滤字段。"""
    if field == "number":
        return str(record.number)
    if field == "time":
        return time_text
    if field == "source":
        return record.source
    if field == "destination":
        return record.destination
    if field == "protocol":
        return record.protocol
    if field == "length":
        return str(record.length)
    if field == "info":
        return record.info
    return format_field_value(record.fields.get(field))


def config_path(base_dir: Optional[str] = None) -> str:
    if base_dir:
        return os.path.join(base_dir, "columns.json")
    env = os.environ.get("PACKETSCOPE_CONFIG_DIR")
    if env:
        return os.path.join(env, "columns.json")
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Roaming")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "PacketScope", "columns.json")


def columns_to_data(columns: List[ColumnSpec]) -> dict:
    return {
        "version": 1,
        "columns": [
            {
                "title": col.title,
                "field": col.field,
                "width": int(col.width),
                "visible": bool(col.visible),
            }
            for col in columns
        ],
    }


def columns_from_data(data: Any) -> List[ColumnSpec]:
    columns: List[ColumnSpec] = []
    if isinstance(data, dict):
        raw_columns = data.get("columns")
    elif isinstance(data, list):
        raw_columns = data
    else:
        raw_columns = None
    if not isinstance(raw_columns, list):
        return default_columns()
    for item in raw_columns:
        if not isinstance(item, dict):
            continue
        field = str(item.get("field") or "").strip()
        if not field:
            continue
        title = str(item.get("title") or field).strip() or field
        try:
            width = int(item.get("width", 120))
        except (TypeError, ValueError):
            width = 120
        width = max(30, min(width, 2000))
        visible = bool(item.get("visible", True))
        columns.append(ColumnSpec(title, field, width, visible))
    if not any(col.visible for col in columns):
        return default_columns()
    return columns


def load_columns(path: Optional[str] = None) -> List[ColumnSpec]:
    """加载用户列配置；不存在或格式非法时返回默认列。"""
    target = path or config_path()
    try:
        with open(target, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return default_columns()
    columns = columns_from_data(data)
    if not columns:
        return default_columns()
    return columns


def save_columns(columns: List[ColumnSpec], path: Optional[str] = None) -> str:
    """以原子方式保存列配置，返回写入路径。"""
    target = path or config_path()
    directory = os.path.dirname(os.path.abspath(target))
    os.makedirs(directory, exist_ok=True)
    temp = target + ".tmp"
    with open(temp, "w", encoding="utf-8") as fh:
        json.dump(columns_to_data(columns), fh, ensure_ascii=False, indent=2)
    os.replace(temp, target)
    return target
