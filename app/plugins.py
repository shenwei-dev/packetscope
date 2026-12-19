"""插件式协议解析框架。

在项目根目录的 ``plugins/`` 下放置 ``*.py`` 文件即可扩展协议解析（Python 插件）：

    from app.plugins import PluginResult
    from app.models import FieldNode

    NAME = "MyProto"
    FIELDS = {"myproto.cmd": "str"}  # 可选：注册显示过滤器字段类型

    def analyze(payload: bytes, context: dict):
        # context: sport/dport/transport/src/dst/offset/length
        if not payload.startswith(b"MYPROTO"):
            return None
        return PluginResult(
            protocol="MyProto",
            info=f"CMD ...",
            fields={"myproto.cmd": "..."},
            nodes=[FieldNode("Command", "...", context["offset"], 7)],
        )

返回 None 表示不处理该载荷；抛异常会被捕获并记录到 registry.errors，不影响内置解析器。
"""
from __future__ import annotations

import importlib.util
import os
import sys
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .models import ExpertInfo, FieldNode

PluginAnalyzer = Callable[[bytes, Dict[str, Any]], Optional["PluginResult"]]


@dataclass
class PluginResult:
    """插件解析结果。"""

    protocol: str
    info: str = ""
    fields: Dict[str, Any] = field(default_factory=dict)
    nodes: List[Any] = field(default_factory=list)
    expert: List[Any] = field(default_factory=list)


class PluginRegistry:
    """线程安全的插件注册表。"""

    def __init__(self) -> None:
        self._plugins: List[tuple] = []
        self.errors: Dict[str, str] = {}
        self.loaded_files: List[str] = []
        self._lock = threading.RLock()

    def clear(self) -> None:
        with self._lock:
            self._plugins.clear()
            self.errors.clear()
            self.loaded_files.clear()

    def register(self, name: str, analyzer: PluginAnalyzer) -> None:
        with self._lock:
            self._plugins = [(n, fn) for n, fn in self._plugins if n != name]
            self._plugins.append((name, analyzer))

    def unregister(self, name: str) -> None:
        with self._lock:
            self._plugins = [(n, fn) for n, fn in self._plugins if n != name]

    def names(self) -> List[str]:
        with self._lock:
            return [name for name, _fn in self._plugins]

    def analyze(self, payload: bytes, context: Dict[str, Any]) -> Optional[PluginResult]:
        with self._lock:
            plugins = list(self._plugins)
        for name, analyzer in plugins:
            try:
                result = analyzer(payload, context)
            except Exception as exc:
                with self._lock:
                    self.errors[name] = f"{type(exc).__name__}: {exc}"
                continue
            if result is None:
                continue
            if isinstance(result, dict):
                result = PluginResult(
                    protocol=str(result.get("protocol") or name),
                    info=str(result.get("info") or ""),
                    fields=dict(result.get("fields") or {}),
                    nodes=list(result.get("nodes") or []),
                    expert=list(result.get("expert") or []),
                )
            if not isinstance(result, PluginResult):
                with self._lock:
                    self.errors[name] = f"返回值类型无效：{type(result).__name__}"
                continue
            if not result.protocol:
                result.protocol = name
            return result
        return None

    def load_directory(self, directory: str) -> List[str]:
        """加载目录下的插件文件，返回成功加载的文件名列表。"""
        loaded: List[str] = []
        if not os.path.isdir(directory):
            return loaded
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if root not in sys.path:
            sys.path.insert(0, root)
        for filename in sorted(os.listdir(directory)):
            if not filename.endswith(".py") or filename.startswith("_"):
                continue
            path = os.path.join(directory, filename)
            module_name = "packetscope_plugin_" + os.path.splitext(filename)[0]
            try:
                spec = importlib.util.spec_from_file_location(module_name, path)
                if spec is None or spec.loader is None:
                    raise ImportError("无法创建模块规格")
                module = importlib.util.module_from_spec(spec)
                sys.modules[module_name] = module
                spec.loader.exec_module(module)
                analyzer = getattr(module, "analyze", None)
                if not callable(analyzer):
                    raise ValueError("插件缺少 analyze(payload, context) 函数")
                name = str(getattr(module, "NAME", os.path.splitext(filename)[0]))
                field_types = getattr(module, "FIELDS", None)
                if isinstance(field_types, dict) and field_types:
                    from .display_filter import register_field_types
                    from .display_filter import register_protocol_alias

                    register_field_types({str(k): str(v) for k, v in field_types.items()})
                    register_protocol_alias(name)
                elif name:
                    from .display_filter import register_protocol_alias

                    register_protocol_alias(name)
                self.register(name, analyzer)
                with self._lock:
                    if filename not in self.loaded_files:
                        self.loaded_files.append(filename)
                loaded.append(filename)
            except Exception as exc:
                with self._lock:
                    self.errors[filename] = f"{type(exc).__name__}: {exc}"
        return loaded


_registry = PluginRegistry()
_default_loaded = False


def get_registry() -> PluginRegistry:
    return _registry


def default_plugins_dir() -> str:
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "plugins")


def ensure_default_plugins() -> PluginRegistry:
    """首次调用时加载项目自带的 plugins/ 目录。"""
    global _default_loaded
    if not _default_loaded:
        _default_loaded = True
        _registry.load_directory(default_plugins_dir())
    return _registry


def reload_plugins(directory: Optional[str] = None) -> PluginRegistry:
    """清空并重新加载指定目录（默认 plugins/），便于测试或运行期重载。"""
    global _default_loaded
    _registry.clear()
    _registry.load_directory(directory or default_plugins_dir())
    _default_loaded = True
    return _registry


def coerce_node(node: Any) -> FieldNode:
    """把插件返回的节点（FieldNode / dict / tuple）统一为 FieldNode。"""
    if isinstance(node, FieldNode):
        return node
    if isinstance(node, dict):
        return FieldNode(
            name=str(node.get("name", "")),
            value=str(node.get("value", "")),
            offset=int(node.get("offset", -1)),
            length=int(node.get("length", 0)),
            children=[coerce_node(child) for child in node.get("children", []) or []],
        )
    if isinstance(node, (tuple, list)):
        values = list(node) + [""] * (5 - len(node))
        name, value, offset, length, children = values[:5]
        return FieldNode(
            name=str(name),
            value=str(value),
            offset=int(offset),
            length=int(length),
            children=[coerce_node(child) for child in (children or [])],
        )
    raise TypeError(f"不支持的插件节点类型：{type(node).__name__}")
