"""PySide6 主窗口：显示过滤器 + 协议树字节高亮 + 会话/流 + 专家信息 + 后台加载。"""
from __future__ import annotations

import os
import threading
from datetime import datetime
from queue import Empty, Queue
from typing import Any, Dict, List, Optional, Sequence

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QFont, QKeySequence, QPainter, QPen, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QStatusBar,
    QTabWidget,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.analytics import AnalyticsStore
from app.audit import AuditLog
from app.autosave import SessionAutosave
from app.capture import CaptureEngine, capture_readiness, list_interfaces, load_file_records
from app.coloring import ColoringEngine, ColoringRule
from app.columns import ColumnSpec, column_value, default_columns, load_columns, save_columns
from app.display_filter import CompiledFilter, FilterSyntaxError, compile_filter
from app.export_objects import extract_http_objects
from app.flows import Flow, FlowTracker, follow_events, follow_stream
from app.http_export import build_curl_commands, save_har
from app.models import FieldNode, PacketRecord, format_hexdump
from app.nameres import NameResolver
from app.privacy import redact_text
from app.search import SEARCH_MODES, build_matcher
from app.stats import length_distribution, protocol_hierarchy, throughput_series, top_talkers
from app.tls_decrypt import KeyLog, load_keylog
from ui.coloring_dialog import ColoringDialog
from ui.columns_dialog import ColumnsDialog
from ui.export_dialog import HttpObjectsDialog

COLUMNS = ("#", "时间", "源地址", "目的地址", "协议", "长度", "摘要")

# Qt.ItemDataRole 数值常量：data() 在滚动重绘时会被高频调用，直接比较整数避免枚举属性查找开销
_ROLE_DISPLAY = getattr(Qt.DisplayRole, "value", 0)
_ROLE_TOOLTIP = getattr(Qt.ToolTipRole, "value", 3)
_ROLE_TEXT_ALIGN = getattr(Qt.TextAlignmentRole, "value", 7)
_ROLE_BACKGROUND = getattr(Qt.BackgroundRole, "value", 8)
_ROLE_FOREGROUND = getattr(Qt.ForegroundRole, "value", 9)
_RIGHT_ALIGN = Qt.AlignRight | Qt.AlignVCenter
SAMPLE_SQL = """-- 表 packets(no, ts, source, destination, protocol, length, info, sport, dport)
-- 表 http_messages(no, ts, stream, is_request, method, host, uri, status_code, content_type, user_agent)
-- 表 dns_messages(no, ts, id, qname, qtype, is_response, rcode, answers)
-- 视图 protocol_stats / conversations（仅允许只读查询）
-- 示例：按协议统计数据包数量与平均长度
SELECT protocol, COUNT(*) AS packets, ROUND(AVG(length), 1) AS avg_len
FROM packets
GROUP BY protocol
ORDER BY packets DESC;"""


def _format_bytes(value: float) -> str:
    units = ("B", "KB", "MB", "GB", "TB")
    number = float(value)
    for unit in units:
        if abs(number) < 1024 or unit == units[-1]:
            return f"{number:.1f} {unit}" if unit != "B" else f"{int(number)} B"
        number /= 1024.0
    return f"{value} B"


def _format_rate(bps: float) -> str:
    return f"{_format_bytes(bps / 8.0)}/s ({bps:.0f} bps)"


class RateChart(QWidget):
    """实时速率曲线：绘制最近采样的 pps 与 bps 两条折线。"""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._samples: List[tuple] = []
        self.setMinimumHeight(120)
        self.setMaximumHeight(150)

    def add_sample(self, pps: float, bps: float) -> None:
        self._samples.append((float(pps), float(bps)))
        if len(self._samples) > 120:
            del self._samples[: len(self._samples) - 120]
        self.update()

    def clear(self) -> None:
        self._samples.clear()
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt 接口
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        rect = self.rect()
        painter.fillRect(rect, QColor("#fafafa"))
        plot = rect.adjusted(8, 24, -8, -8)
        painter.setPen(QPen(QColor("#d0d0d0"), 1))
        painter.drawRect(plot)
        painter.setPen(QColor("#444444"))
        painter.drawText(8, 16, "实时速率（最近 60 秒）：蓝=包/秒  橙=比特/秒")
        if len(self._samples) < 2:
            painter.setPen(QColor("#888888"))
            painter.drawText(plot, Qt.AlignCenter, "采集数据中…")
            return
        max_pps = max(max(sample[0] for sample in self._samples), 1e-9)
        max_bps = max(max(sample[1] for sample in self._samples), 1e-9)
        width = plot.width()
        height = plot.height()

        def draw_series(index: int, maximum: float, color: QColor) -> None:
            painter.setPen(QPen(color, 2))
            count = len(self._samples)
            previous = None
            for i, sample in enumerate(self._samples):
                x = plot.left() + int(width * i / max(count - 1, 1))
                y = plot.bottom() - int((sample[index] / maximum) * (height - 2))
                if previous is not None:
                    painter.drawLine(previous[0], previous[1], x, y)
                previous = (x, y)
            last = self._samples[-1][index]
            label = f"{last:.1f} 包/s" if index == 0 else _format_bytes(last / 8.0) + "/s"
            painter.setPen(color)
            painter.drawText(plot.left() + 6 + (0 if index == 0 else 130), plot.top() + 14, label)

        draw_series(0, max_pps, QColor("#1565c0"))
        draw_series(1, max_bps, QColor("#ef6c00"))


class PacketTableView(QTableView):
    """尺寸变化时通知主窗口重新分配列宽，避免左侧列表出现横向滚动条。"""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.resize_callback = None

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt 接口
        super().resizeEvent(event)
        if self.resize_callback is not None:
            self.resize_callback()


class PacketTableModel(QAbstractTableModel):
    """支持显示过滤的虚拟化数据包表格模型。"""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._records: List[PacketRecord] = []
        self._visible: List[int] = []
        self._visible_by_number: Dict[int, int] = {}
        self._filter: Optional[CompiledFilter] = None
        self._time_mode = "absolute"
        self._coloring = ColoringEngine()
        self._resolver: Optional[NameResolver] = None
        self.resolver_enabled = True
        self._all_columns: List[ColumnSpec] = default_columns()
        self._columns: List[ColumnSpec] = [col for col in self._all_columns if col.visible]
        # 滚动重绘时每行会多次请求 Display/Foreground/Background，按记录下标缓存结果
        self._color_cache: Dict[int, tuple] = {}
        self._time_cache: Dict[int, str] = {}
        self._display_cache: Dict[int, tuple] = {}

    def set_columns(self, columns: List[ColumnSpec]) -> None:
        self.beginResetModel()
        self._all_columns = [
            ColumnSpec(col.title, col.field, col.width, col.visible) for col in columns
        ]
        self._columns = [col for col in self._all_columns if col.visible] or [
            ColumnSpec("#", "number", 58)
        ]
        self._display_cache.clear()
        self.endResetModel()

    def export_columns(self) -> List[ColumnSpec]:
        return [
            ColumnSpec(col.title, col.field, col.width, col.visible) for col in self._all_columns
        ]

    def visible_columns(self) -> List[ColumnSpec]:
        return list(self._columns)

    def set_coloring_rules(self, rules: List[ColoringRule]) -> None:
        self.beginResetModel()
        self._coloring = ColoringEngine(rules)
        self._color_cache.clear()
        self.endResetModel()

    def export_coloring_rules(self) -> List[ColoringRule]:
        return self._coloring.export_rules()

    def coloring_invalid_rules(self) -> List[ColoringRule]:
        return self._coloring.invalid_rules()

    def set_resolver(self, resolver: Optional[NameResolver]) -> None:
        self._resolver = resolver

    def set_time_mode(self, mode: str) -> None:
        if mode not in ("absolute", "relative", "delta"):
            return
        if mode == self._time_mode:
            return
        self.beginResetModel()
        self._time_mode = mode
        self._time_cache.clear()
        self._display_cache.clear()
        self.endResetModel()

    def _format_time(self, record_index: int, record: PacketRecord) -> str:
        cached = self._time_cache.get(record_index)
        if cached is not None:
            return cached
        if self._time_mode == "relative":
            base = self._records[0].timestamp if self._records else record.timestamp
            text = f"{record.timestamp - base:.6f}"
        elif self._time_mode == "delta":
            if record_index <= 0:
                text = "0.000000"
            else:
                text = f"{record.timestamp - self._records[record_index - 1].timestamp:.6f}"
        else:
            text = datetime.fromtimestamp(record.timestamp).strftime("%H:%M:%S.%f")[:-3]
        self._time_cache[record_index] = text
        return text

    # --- Qt 模型接口 ---
    def rowCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._visible)

    def columnCount(self, parent=QModelIndex()) -> int:
        return len(self._columns)

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole):
        # 快速路径：滚动重绘会频繁调用 data()，先按 role 整数分支，未处理的角色立即返回
        if role == _ROLE_DISPLAY:
            row = index.row()
            if row < 0 or row >= len(self._visible):
                return None
            record_index = self._visible[row]
            row_text = self._display_cache.get(record_index)
            if row_text is None:
                record = self._records[record_index]
                values = []
                for spec in self._columns:
                    if spec.field == "time":
                        values.append(self._format_time(record_index, record))
                    else:
                        values.append(column_value(record, spec.field))
                row_text = tuple(values)
                self._display_cache[record_index] = row_text
            column = index.column()
            if 0 <= column < len(row_text):
                return row_text[column]
            return None

        if role == _ROLE_FOREGROUND or role == _ROLE_BACKGROUND:
            row = index.row()
            if row < 0 or row >= len(self._visible):
                return None
            record_index = self._visible[row]
            colors = self._color_cache.get(record_index)
            if colors is None:
                colors = self._compute_row_colors(self._records[record_index])
                self._color_cache[record_index] = colors
            return colors[0] if role == _ROLE_FOREGROUND else colors[1]

        if role == _ROLE_TEXT_ALIGN:
            column = index.column()
            if 0 <= column < len(self._columns) and self._columns[column].field in ("number", "length"):
                return _RIGHT_ALIGN
            return None

        if role == _ROLE_TOOLTIP:
            row = index.row()
            if row < 0 or row >= len(self._visible):
                return None
            column = index.column()
            if column < 0 or column >= len(self._columns):
                return None
            record = self._records[self._visible[row]]
            spec = self._columns[column]
            if self.resolver_enabled and self._resolver is not None and spec.field in ("source", "destination"):
                address = record.source if spec.field == "source" else record.destination
                lines = [address]
                name = self._resolver.name_for_ip(address)
                if name:
                    lines.append(f"域名：{name}")
                vendor = self._resolver.vendor_for_mac(address)
                if vendor:
                    lines.append(f"厂商：{vendor}")
                if len(lines) > 1:
                    return "\n".join(lines)
            if spec.field == "info":
                return record.info
            text_value = column_value(record, spec.field)
            if len(text_value) > 30:
                return text_value
            return None
        return None

    def _compute_row_colors(self, record: PacketRecord):
        fg_hex, bg_hex = self._coloring.color_for(record.fields, record.layers)
        foreground = QColor(fg_hex) if fg_hex and QColor(fg_hex).isValid() else None
        background = QColor(bg_hex) if bg_hex and QColor(bg_hex).isValid() else None
        return foreground, background

    def headerData(self, section: int, orientation: int, role: int = Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal and 0 <= section < len(self._columns):
            return self._columns[section].title
        return None

    # --- 数据访问 ---
    def record_at(self, visible_row: int) -> Optional[PacketRecord]:
        if 0 <= visible_row < len(self._visible):
            return self._records[self._visible[visible_row]]
        return None

    def row_for_number(self, number: int) -> Optional[int]:
        return self._visible_by_number.get(number)

    @property
    def total_count(self) -> int:
        return len(self._records)

    def records_snapshot(self) -> List[PacketRecord]:
        return list(self._records)

    @property
    def filter_active(self) -> bool:
        return self._filter is not None

    def append_many(self, records: List[PacketRecord]) -> int:
        if not records:
            return 0
        start_all = len(self._records)
        self._records.extend(records)
        compiled = self._filter
        if compiled is None:
            new_visible = list(range(start_all, len(self._records)))
        else:
            new_visible = [
                start_all + offset
                for offset, record in enumerate(records)
                if compiled.matches(record.fields, record.layers)
            ]
        if new_visible:
            start = len(self._visible)
            self.beginInsertRows(QModelIndex(), start, start + len(new_visible) - 1)
            self._visible.extend(new_visible)
            for row_index, record_index in enumerate(new_visible, start=start):
                self._visible_by_number[self._records[record_index].number] = row_index
            self.endInsertRows()
        return len(new_visible)

    def set_filter(self, compiled: Optional[CompiledFilter]) -> None:
        self.beginResetModel()
        self._filter = compiled
        if compiled is None:
            self._visible = list(range(len(self._records)))
        else:
            self._visible = [
                index
                for index, record in enumerate(self._records)
                if compiled.matches(record.fields, record.layers)
            ]
        self._visible_by_number = {
            self._records[record_index].number: row_index
            for row_index, record_index in enumerate(self._visible)
        }
        self.endResetModel()

    def clear(self) -> None:
        self.beginResetModel()
        self._records.clear()
        self._visible.clear()
        self._visible_by_number.clear()
        self._color_cache.clear()
        self._time_cache.clear()
        self._display_cache.clear()
        self.endResetModel()


class SqlResultModel(QAbstractTableModel):
    """SQL 查询结果的只读表格模型。"""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._columns: List[str] = []
        self._rows: List[Sequence[Any]] = []

    def set_data(self, columns: List[str], rows: List[Sequence[Any]]) -> None:
        self.beginResetModel()
        self._columns = columns
        self._rows = rows
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(self, parent=QModelIndex()) -> int:
        return len(self._columns)

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole):
        if not index.isValid():
            return None
        if role == Qt.DisplayRole:
            return str(self._rows[index.row()][index.column()])
        return None

    def headerData(self, section: int, orientation: int, role: int = Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal and section < len(self._columns):
            return self._columns[section]
        return None


class FileLoadWorker(QThread):
    """后台线程：流式读取 pcap/pcapng 并分批构建记录。"""

    batchReady = Signal(list)
    progress = Signal(int, int)
    finishedLoad = Signal(int, str, object)

    def __init__(self, path: str, parent=None) -> None:
        super().__init__(parent)
        self.path = path
        self.tracker = FlowTracker()
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    def run(self) -> None:  # noqa: D401 - QThread 接口
        count = 0
        error = ""
        try:
            def on_batch(records: List[PacketRecord]) -> None:
                if not self._cancel.is_set():
                    self.batchReady.emit(records)

            count = load_file_records(
                self.path,
                tracker=self.tracker,
                on_batch=on_batch,
                on_progress=lambda pos, size: self.progress.emit(int(pos), int(size)),
                is_cancelled=self._cancel.is_set,
                limit=0,
                batch_size=500,
            )
        except Exception as exc:
            error = str(exc)
        self.finishedLoad.emit(int(count), error, self.tracker)


class MainWindow(QMainWindow):
    """PacketScope 主窗口。"""

    def __init__(self) -> None:
        super().__init__()
        self.engine = CaptureEngine()
        self.analytics = AnalyticsStore()
        self.queue: Queue[PacketRecord] = Queue()
        self.engine.set_callback(self.queue.put)
        self.iface_map: Dict[str, str] = {}
        self.worker: Optional[FileLoadWorker] = None
        self._loading_name = ""

        self._current_record: Optional[PacketRecord] = None
        self._current_raw: bytes = b""
        self._current_follow_flow: Optional[Flow] = None
        self.expert_entries: List[tuple] = []
        self._expert_dirty = True
        self._conv_dirty = True
        self._stats_tick = 0
        self._last_stats: Dict[str, Any] = {}
        self._keylog: Optional[KeyLog] = None
        self._keylog_path: Optional[str] = None
        self.name_resolver = NameResolver()
        self.audit = AuditLog(os.environ.get("PACKETSCOPE_AUDIT_LOG") or None)
        self._redact_enabled = False
        self.autosave = SessionAutosave()
        self._autosave_last_count = 0
        env_keylog = os.environ.get("SSLKEYLOGFILE")
        if env_keylog and os.path.isfile(env_keylog):
            try:
                self._keylog = load_keylog(env_keylog)
                self._keylog_path = env_keylog
            except Exception:
                self._keylog = None
        self._detail_stats_text = ""
        self._detail_stats_tick = 0
        self._detail_stats_record_count = -1
        self._sql_columns: List[str] = []
        self._sql_rows: Sequence[Any] = []

        self.setWindowTitle("PacketScope - 专业抓包分析器")
        self.resize(1500, 940)
        self.setMinimumSize(1140, 720)

        self._build_ui()
        self.packet_model.set_resolver(self.name_resolver)
        self.packet_model.set_columns(load_columns())
        self._apply_columns()
        self._populate_interfaces()
        self._refresh_readiness()
        self._refresh_stats()

        self.queue_timer = QTimer(self)
        self.queue_timer.timeout.connect(self._drain_queue)
        self.queue_timer.start(50)

        self.stats_timer = QTimer(self)
        self.stats_timer.timeout.connect(self._refresh_stats)
        self.stats_timer.start(500)

        self.autosave_timer = QTimer(self)
        self.autosave_timer.timeout.connect(self._on_autosave_tick)
        self.autosave_timer.start(10000)

        QTimer.singleShot(600, self._check_autosave_recovery)

    # ------------------------------------------------------------------
    # UI 构建
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        self._build_menu()
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        self.banner = QLabel()
        self.banner.setWordWrap(True)
        self.banner.setMinimumHeight(34)
        layout.addWidget(self.banner)

        # 抓包工具栏
        toolbar = QWidget()
        toolbar_layout = QHBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(0, 0, 0, 0)
        toolbar_layout.setSpacing(6)

        toolbar_layout.addWidget(QLabel("网卡"))
        self.iface_combo = QComboBox()
        self.iface_combo.setMinimumWidth(200)
        toolbar_layout.addWidget(self.iface_combo)

        toolbar_layout.addWidget(QLabel("BPF 过滤"))
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("例如：tcp port 80 或 host 8.8.8.8")
        self.filter_edit.setMinimumWidth(150)
        toolbar_layout.addWidget(self.filter_edit)

        self.promisc_check = QCheckBox("混杂模式")
        self.promisc_check.setChecked(True)
        toolbar_layout.addWidget(self.promisc_check)

        self.start_btn = QPushButton("开始抓包")
        self.start_btn.clicked.connect(self.on_start)
        toolbar_layout.addWidget(self.start_btn)
        self.stop_btn = QPushButton("停止")
        self.stop_btn.clicked.connect(self.on_stop)
        self.stop_btn.setEnabled(False)
        toolbar_layout.addWidget(self.stop_btn)
        self.clear_btn = QPushButton("清空")
        self.clear_btn.clicked.connect(self.on_clear)
        toolbar_layout.addWidget(self.clear_btn)
        self.open_btn = QPushButton("打开文件")
        self.open_btn.clicked.connect(self.on_open)
        toolbar_layout.addWidget(self.open_btn)
        self.save_btn = QPushButton("保存文件")
        self.save_btn.clicked.connect(self.on_save)
        toolbar_layout.addWidget(self.save_btn)
        layout.addWidget(toolbar)

        # 显示过滤器栏
        filter_bar = QWidget()
        filter_layout = QHBoxLayout(filter_bar)
        filter_layout.setContentsMargins(0, 0, 0, 0)
        filter_layout.setSpacing(6)
        filter_layout.addWidget(QLabel("显示过滤器"))
        self.display_filter_edit = QLineEdit()
        self.display_filter_edit.setPlaceholderText(
            "例如：http.request && ip.addr == 192.168.1.0/24  或  dns.qname contains example.com"
        )
        self.display_filter_edit.setMinimumWidth(320)
        self.display_filter_edit.returnPressed.connect(self.on_apply_filter)
        filter_layout.addWidget(self.display_filter_edit, 1)
        self.apply_filter_btn = QPushButton("应用")
        self.apply_filter_btn.clicked.connect(self.on_apply_filter)
        filter_layout.addWidget(self.apply_filter_btn)
        self.clear_filter_btn = QPushButton("清除过滤")
        self.clear_filter_btn.clicked.connect(self.on_clear_filter)
        filter_layout.addWidget(self.clear_filter_btn)
        filter_layout.addWidget(QLabel("时间"))
        self.time_combo = QComboBox()
        self.time_combo.addItems(["绝对时间", "相对时间", "包间隔"])
        self.time_combo.setToolTip("数据包列表的时间显示方式")
        self.time_combo.currentIndexChanged.connect(self._on_time_mode_changed)
        filter_layout.addWidget(self.time_combo)
        self.filter_status = QLabel("显示全部数据包")
        self.filter_status.setMinimumWidth(170)
        self.filter_status.setStyleSheet("color: #555;")
        filter_layout.addWidget(self.filter_status)
        layout.addWidget(filter_bar)

        # 查找栏（默认隐藏，Ctrl+F 打开）
        self.find_bar = QWidget()
        find_layout = QHBoxLayout(self.find_bar)
        find_layout.setContentsMargins(0, 0, 0, 0)
        find_layout.setSpacing(6)
        find_layout.addWidget(QLabel("查找数据包"))
        self.find_edit = QLineEdit()
        self.find_edit.setPlaceholderText("字符串 / 十六进制字节（如 47455420）/ 正则表达式")
        self.find_edit.setMinimumWidth(320)
        self.find_edit.returnPressed.connect(lambda: self._find_next(True))
        self.find_edit.textChanged.connect(lambda _text: self.find_status.setText(""))
        find_layout.addWidget(self.find_edit, 1)
        self.find_mode_combo = QComboBox()
        self.find_mode_combo.addItems(list(SEARCH_MODES))
        find_layout.addWidget(self.find_mode_combo)
        self.find_prev_btn = QPushButton("上一个")
        self.find_prev_btn.clicked.connect(lambda: self._find_next(False))
        find_layout.addWidget(self.find_prev_btn)
        self.find_next_btn = QPushButton("下一个")
        self.find_next_btn.clicked.connect(lambda: self._find_next(True))
        find_layout.addWidget(self.find_next_btn)
        self.find_status = QLabel("")
        self.find_status.setMinimumWidth(200)
        find_layout.addWidget(self.find_status)
        self.find_close_btn = QPushButton("关闭")
        self.find_close_btn.clicked.connect(self._hide_find_bar)
        find_layout.addWidget(self.find_close_btn)
        self.find_bar.setVisible(False)
        layout.addWidget(self.find_bar)

        splitter = QSplitter(Qt.Horizontal)
        splitter.setHandleWidth(4)
        splitter.setChildrenCollapsible(False)
        self._build_packet_panel(splitter)
        self._build_detail_panel(splitter)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([920, 540])
        layout.addWidget(splitter, 1)

        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.load_status = QLabel("")
        self.status_bar.addPermanentWidget(self.load_status)

    def _build_menu(self) -> None:
        menubar = self.menuBar()
        file_menu = menubar.addMenu("文件(&F)")
        self._add_action(file_menu, "打开抓包文件…", self.on_open, QKeySequence.Open)
        self._add_action(file_menu, "保存抓包文件…", self.on_save, QKeySequence.Save)
        file_menu.addSeparator()
        self._add_action(file_menu, "导出 HTTP 对象…", self.on_export_http_objects)
        self._add_action(file_menu, "导出 HAR…", self.on_export_har)
        self._add_action(file_menu, "保存 DuckDB 分析库…", self.on_sql_save_db)
        file_menu.addSeparator()
        self._add_action(file_menu, "退出", self.close)

        view_menu = menubar.addMenu("视图(&V)")
        self._add_action(view_menu, "查找数据包", self.show_find_bar, QKeySequence.Find)
        view_menu.addSeparator()
        self._add_action(view_menu, "启用名称解析", self.on_toggle_name_resolution, checkable=True, checked=True)
        self._add_action(view_menu, "脱敏显示/导出", self.on_toggle_redact, checkable=True, checked=False)
        self._add_action(view_menu, "着色规则…", self.on_edit_coloring_rules)
        self._add_action(view_menu, "列配置…", self.on_edit_columns)
        view_menu.addSeparator()
        self._add_action(view_menu, "加载 TLS 密钥日志…", self.on_load_keylog)
        self._add_action(view_menu, "清除 TLS 密钥日志", self.on_clear_keylog)

    def _add_action(self, menu, text: str, slot, shortcut=None, checkable: bool = False, checked: bool = False) -> QAction:
        action = QAction(text, self)
        if shortcut is not None:
            action.setShortcut(shortcut)
        if checkable:
            action.setCheckable(True)
            action.setChecked(checked)
        action.triggered.connect(slot)
        menu.addAction(action)
        return action

    def _build_packet_panel(self, splitter: QSplitter) -> None:
        panel = QWidget()
        panel.setMinimumWidth(330)
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(0, 0, 0, 0)
        self.packet_model = PacketTableModel(self)
        self.table = PacketTableView()
        self.table.setModel(self.packet_model)
        self.table.resize_callback = self._fit_columns
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setWordWrap(False)
        self.table.setShowGrid(False)
        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.Fixed)
        self.table.verticalHeader().setDefaultSectionSize(26)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(False)
        self.table.horizontalHeader().setMinimumHeight(32)
        self.table.selectionModel().currentChanged.connect(self.on_selection_changed)
        panel_layout.addWidget(self.table)
        splitter.addWidget(panel)

    def _build_detail_panel(self, splitter: QSplitter) -> None:
        self.tabs = QTabWidget()

        # --- 详情 ---
        detail_widget = QWidget()
        detail_layout = QVBoxLayout(detail_widget)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        detail_splitter = QSplitter(Qt.Vertical)
        self.detail_tree = QTreeWidget()
        self.detail_tree.setHeaderLabel("协议字段（点击字段高亮对应字节）")
        self.detail_tree.setAlternatingRowColors(True)
        self.detail_tree.currentItemChanged.connect(self._on_tree_item_changed)
        self.hex_view = QTextEdit()
        self.hex_view.setReadOnly(True)
        self.hex_view.setLineWrapMode(QTextEdit.NoWrap)
        mono = QFont("Consolas", 10)
        mono.setStyleHint(QFont.Monospace)
        self.hex_view.setFont(mono)
        detail_splitter.addWidget(self.detail_tree)
        detail_splitter.addWidget(self.hex_view)
        detail_splitter.setStretchFactor(0, 1)
        detail_splitter.setStretchFactor(1, 1)
        detail_layout.addWidget(detail_splitter)
        self.tabs.addTab(detail_widget, "详情")
        self.detail_tab = detail_widget

        # --- 会话/流 ---
        conv_widget = QWidget()
        conv_layout = QVBoxLayout(conv_widget)
        conv_layout.setContentsMargins(0, 0, 0, 0)
        conv_actions = QHBoxLayout()
        self.conv_refresh_btn = QPushButton("刷新")
        self.conv_refresh_btn.clicked.connect(self._refresh_conversations)
        conv_actions.addWidget(self.conv_refresh_btn)
        self.follow_selected_btn = QPushButton("跟踪会话")
        self.follow_selected_btn.clicked.connect(self.on_follow_selected)
        conv_actions.addWidget(self.follow_selected_btn)
        self.follow_packet_btn = QPushButton("跟踪当前流")
        self.follow_packet_btn.clicked.connect(self.on_follow_current_packet)
        conv_actions.addWidget(self.follow_packet_btn)
        self.copy_curl_btn = QPushButton("复制 curl")
        self.copy_curl_btn.clicked.connect(self.on_copy_curl)
        conv_actions.addWidget(self.copy_curl_btn)
        self.only_conv_btn = QPushButton("仅看此会话")
        self.only_conv_btn.clicked.connect(self.on_only_this_conversation)
        conv_actions.addWidget(self.only_conv_btn)
        conv_actions.addStretch(1)
        conv_layout.addLayout(conv_actions)

        self.conv_table = QTableWidget(0, 9)
        self.conv_table.setHorizontalHeaderLabels(
            ["流", "协议", "客户端", "服务端", "包数", "字节", "时长(s)", "速率", "重传"]
        )
        self.conv_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.conv_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.conv_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.conv_table.verticalHeader().setVisible(False)
        self.conv_table.horizontalHeader().setStretchLastSection(True)
        self.conv_table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.conv_table.cellDoubleClicked.connect(lambda *_: self.on_follow_selected())
        conv_splitter = QSplitter(Qt.Vertical)
        conv_splitter.addWidget(self.conv_table)
        follow_panel = QWidget()
        follow_layout = QVBoxLayout(follow_panel)
        follow_layout.setContentsMargins(0, 0, 0, 0)
        follow_header = QHBoxLayout()
        follow_header.setContentsMargins(0, 0, 0, 0)
        self.follow_title = QLabel("选择一个会话，点击“跟踪会话”查看重组后的字节流")
        follow_header.addWidget(self.follow_title, 1)
        follow_header.addWidget(QLabel("流视图"))
        self.follow_mode_combo = QComboBox()
        self.follow_mode_combo.addItems(["ASCII", "Hex"])
        self.follow_mode_combo.currentTextChanged.connect(self._on_follow_mode_changed)
        follow_header.addWidget(self.follow_mode_combo)
        follow_layout.addLayout(follow_header)
        self.follow_view = QTextEdit()
        self.follow_view.setReadOnly(True)
        self.follow_view.setLineWrapMode(QTextEdit.NoWrap)
        self.follow_view.setFont(mono)
        follow_layout.addWidget(self.follow_view)
        conv_splitter.addWidget(follow_panel)
        conv_splitter.setStretchFactor(0, 2)
        conv_splitter.setStretchFactor(1, 3)
        conv_layout.addWidget(conv_splitter)
        self.tabs.addTab(conv_widget, "会话/流")
        self.conv_tab = conv_widget

        # --- 专家信息 ---
        expert_widget = QWidget()
        expert_layout = QVBoxLayout(expert_widget)
        expert_layout.setContentsMargins(0, 0, 0, 0)
        self.expert_table = QTableWidget(0, 3)
        self.expert_table.setHorizontalHeaderLabels(["#", "级别", "说明"])
        self.expert_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.expert_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.expert_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.expert_table.verticalHeader().setVisible(False)
        self.expert_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.expert_table.setColumnWidth(0, 60)
        self.expert_table.setColumnWidth(1, 80)
        self.expert_table.cellClicked.connect(self._on_expert_clicked)
        expert_layout.addWidget(self.expert_table)
        self.tabs.addTab(expert_widget, "专家信息")
        self.expert_tab = expert_widget

        # --- 统计 ---
        stats_widget = QWidget()
        stats_layout = QVBoxLayout(stats_widget)
        stats_layout.setContentsMargins(0, 0, 0, 0)
        self.rate_chart = RateChart()
        stats_layout.addWidget(self.rate_chart)
        self.stats_view = QPlainTextEdit()
        self.stats_view.setReadOnly(True)
        stats_layout.addWidget(self.stats_view, 1)
        self.tabs.addTab(stats_widget, "统计")
        self.stats_tab = stats_widget

        # --- SQL 分析 ---
        sql_widget = QWidget()
        sql_layout = QVBoxLayout(sql_widget)
        sql_layout.setContentsMargins(0, 0, 0, 0)
        self.sql_edit = QPlainTextEdit()
        self.sql_edit.setPlainText(SAMPLE_SQL)
        self.sql_edit.setMaximumHeight(150)
        sql_layout.addWidget(self.sql_edit)
        sql_actions = QHBoxLayout()
        self.run_sql_btn = QPushButton("执行 SQL")
        self.run_sql_btn.clicked.connect(self.on_run_sql)
        sql_actions.addWidget(self.run_sql_btn)
        self.sql_filter_btn = QPushButton("按结果过滤数据包")
        self.sql_filter_btn.setToolTip("查询结果需包含 no 或 frame.number 列")
        self.sql_filter_btn.clicked.connect(self.on_sql_filter)
        sql_actions.addWidget(self.sql_filter_btn)
        self.sql_save_btn = QPushButton("保存 DuckDB…")
        self.sql_save_btn.clicked.connect(self.on_sql_save_db)
        sql_actions.addWidget(self.sql_save_btn)
        self.sql_status = QLabel("只读分析库")
        self.sql_status.setToolTip(
            "可查询表：packets、http_messages、dns_messages；视图：protocol_stats、conversations"
        )
        self.sql_status.setStyleSheet("color: #555;")
        sql_actions.addWidget(self.sql_status)
        sql_actions.addStretch(1)
        sql_layout.addLayout(sql_actions)
        self.sql_result = QTableView()
        self.sql_result.setEditTriggers(QAbstractItemView.NoEditTriggers)
        sql_layout.addWidget(self.sql_result, 1)
        self.tabs.addTab(sql_widget, "SQL 分析")

        self.tabs.currentChanged.connect(self._on_tab_changed)
        splitter.addWidget(self.tabs)

    # ------------------------------------------------------------------
    # 数据与状态
    # ------------------------------------------------------------------
    def _populate_interfaces(self) -> None:
        interfaces = list_interfaces()
        self.iface_map = {label: raw for label, raw in interfaces}
        self.iface_combo.clear()
        self.iface_combo.addItems([label for label, _ in interfaces] or ["未检测到网卡"])

    def _refresh_readiness(self) -> None:
        ready, problems = capture_readiness()
        if ready:
            self.banner.setText("环境就绪：Npcap 原生后端可用，支持实时抓包与丢包统计。")
            self.banner.setStyleSheet(
                "color: #c8e6c9; background: #1e5631; padding: 6px; border-radius: 6px;"
            )
        else:
            detail = "；".join(problems)
            self.banner.setText(
                f"实时抓包不可用：{detail}。仍可打开 pcap/pcapng 文件分析数据。"
            )
            self.banner.setStyleSheet(
                "color: #ffe0a0; background: #5a3b00; padding: 6px; border-radius: 6px;"
            )

    def _append_records(self, records: List[PacketRecord]) -> None:
        if not records:
            return
        self.packet_model.append_many(records)
        self.analytics.ingest(records)
        added_experts = False
        for record in records:
            self.name_resolver.add_record(record)
            for item in record.expert:
                self.expert_entries.append((record.number, item.severity, item.message))
                added_experts = True
        if added_experts:
            self._expert_dirty = True
        self._conv_dirty = True

    def _drain_queue(self) -> None:
        batch: List[PacketRecord] = []
        for _ in range(3000):
            try:
                batch.append(self.queue.get_nowait())
            except Empty:
                break
        if batch:
            self._append_records(batch)
            self._scroll_to_bottom_if_following()

    def _scroll_to_bottom_if_following(self) -> None:
        scrollbar = self.table.verticalScrollBar()
        if scrollbar.value() >= scrollbar.maximum() - 2:
            self.table.scrollToBottom()

    def _clear_view(self) -> None:
        self.packet_model.clear()
        self.analytics.clear()
        self.detail_tree.clear()
        self.hex_view.clear()
        self.stats_view.clear()
        self.rate_chart.clear()
        self._detail_stats_text = ""
        self._detail_stats_tick = 0
        self._detail_stats_record_count = -1
        self.name_resolver.clear()
        self.expert_entries.clear()
        self.expert_table.setRowCount(0)
        self._expert_dirty = True
        self.conv_table.setRowCount(0)
        self.follow_title.setText("选择一个会话，点击“跟踪选中会话”查看重组后的字节流")
        self.follow_view.clear()
        self._current_record = None
        self._current_raw = b""
        self._current_follow_flow = None
        self._conv_dirty = True
        self.filter_status.setText("显示全部数据包" if not self.packet_model.filter_active else "匹配 0 / 0 个数据包")

    def _refresh_stats(self) -> None:
        stats = self.engine.get_stats()
        self._last_stats = stats
        self._stats_tick += 1
        started = stats["started_at"]
        started_text = (
            datetime.fromtimestamp(started).strftime("%Y-%m-%d %H:%M:%S") if started else "-"
        )
        protocols = sorted(stats["protocols"].items(), key=lambda item: (-item[1], item[0]))
        lines = [f"{name:<14} {count:>6}" for name, count in protocols] or ["(无)"]
        if stats["running"]:
            self.rate_chart.add_sample(stats["pps"], stats["bps"])
        summary_text = (
            "会话统计\n"
            "----------------------------------------\n"
            f"数据包总数    : {stats['total']}\n"
            f"累计字节数    : {stats['bytes']} ({_format_bytes(stats['bytes'])})\n"
            f"会话开始时间  : {started_text}\n"
            f"抓包状态      : {'运行中' if stats['running'] else '已停止/未开始'}\n"
            f"实时速率      : {stats['pps']:.1f} 包/s  |  {_format_rate(stats['bps'])}\n"
            f"Npcap 统计    : 接收 {stats['recv']}  |  驱动丢包 {stats['drop']}  |  网卡丢包 {stats['ifdrop']}\n"
            f"分析库记录数  : {self.analytics.count}\n"
            f"会话数        : {len(self.engine.tracker.flows)}\n"
            f"专家条目数    : {len(self.expert_entries)}\n"
            f"TLS 密钥日志  : {self._keylog_path or '未加载'}\n"
            + (f"提示          : {stats['notice']}\n" if stats.get("notice") else "")
            + (f"抓包错误      : {stats['error']}\n" if stats.get("error") else "")
            + "\n协议分布\n"
            "----------------------------------------\n"
            + "\n".join(lines)
            + "\n"
        )
        if self.tabs.currentWidget() is self.stats_tab:
            self._detail_stats_tick += 1
            record_count = self.packet_model.total_count
            if (
                self._detail_stats_tick == 1
                or not self._detail_stats_text
                or record_count != self._detail_stats_record_count
            ):
                self._detail_stats_text = self._build_detail_stats()
                self._detail_stats_record_count = record_count
            summary_text += "\n" + self._detail_stats_text
            if summary_text != self.stats_view.toPlainText():
                self._set_text_keep_scroll(self.stats_view, summary_text)
        visible = self.packet_model.rowCount()
        total = self.packet_model.total_count
        self.status_bar.showMessage(
            f"状态：{'抓包中' if stats['running'] else '空闲'}  |  "
            f"数据包：{total}  |  已显示：{visible}  |  字节：{stats['bytes']}  |  "
            f"接收/丢包：{stats['recv']}/{stats['drop']}  |  数据库：{self.analytics.count}  |  "
            f"队列积压：{self.queue.qsize()}"
        )
        if self.packet_model.filter_active:
            self.filter_status.setText(f"匹配 {visible} / {total} 个数据包")
            self.filter_status.setStyleSheet("color: #1b6e3a;")
        if self.tabs.currentWidget() is self.conv_tab and self._conv_dirty:
            self._refresh_conversations()
        if self.tabs.currentWidget() is self.expert_tab and self._expert_dirty:
            self._refresh_expert_table()

    @staticmethod
    def _set_text_keep_scroll(widget: QPlainTextEdit, text: str) -> None:
        """更新文本时保持滚动条位置，避免定时刷新把用户正在查看的位置强制复位到顶部。"""
        vbar = widget.verticalScrollBar()
        hbar = widget.horizontalScrollBar()
        v_value = vbar.value()
        h_value = hbar.value()
        widget.setPlainText(text)
        # 注意：不要恢复文本光标（会触发 ensureCursorVisible 把视图滚回顶部），只恢复滚动条
        vbar.setValue(min(v_value, vbar.maximum()))
        hbar.setValue(min(h_value, hbar.maximum()))

    # ------------------------------------------------------------------
    # 详细统计
    # ------------------------------------------------------------------
    def _build_detail_stats(self) -> str:
        records = self.packet_model.records_snapshot()
        if not records:
            return "（暂无详细统计）\n"
        if len(records) > 200_000:
            return f"（数据包超过 20 万条，已跳过详细统计计算；当前 {len(records)} 条）\n"
        lines: List[str] = []
        hierarchy = protocol_hierarchy(records)[:8]
        lines.append("协议层级（Top 8）")
        lines.append("-" * 56)
        for row in hierarchy:
            bar = "█" * max(1, int(row["packet_percent"] / 5.0))
            lines.append(
                f"{row['path']:<42} {row['packets']:>6} {row['packet_percent']:>5.1f}% {bar}"
            )
        talkers = top_talkers(records, limit=8)
        if talkers:
            lines.append("")
            lines.append("Top Talkers（按字节）")
            lines.append("-" * 56)
            for row in talkers:
                lines.append(
                    f"{row['address']:<20} {row['bytes']:>10} 字节  {row['packets']:>7} 包  "
                    f"发送 {row['tx_packets']:>6} / 接收 {row['rx_packets']:>6}"
                )
        distribution = length_distribution(records, bucket_size=128)[:12]
        if distribution:
            lines.append("")
            lines.append("包长分布")
            lines.append("-" * 56)
            peak = max(count for _label, count in distribution) or 1
            for label, count in distribution:
                bar = "█" * max(1, int(count / peak * 30))
                lines.append(f"{label:>11} 字节  {count:>7} {bar}")
        series = throughput_series(records, interval=1.0)[:20]
        if series:
            lines.append("")
            lines.append("吞吐（按秒，前 20 秒）")
            lines.append("-" * 56)
            for item in series:
                lines.append(
                    f"t+{item['bucket']:>3}s  {item['packets']:>7} 包  {item['bytes']:>10} 字节"
                )
        return "\n".join(lines) + "\n"

    # ------------------------------------------------------------------
    # 时间显示模式
    # ------------------------------------------------------------------
    def _on_time_mode_changed(self, index: int) -> None:
        mapping = ("absolute", "relative", "delta")
        if 0 <= index < len(mapping):
            self.packet_model.set_time_mode(mapping[index])

    # ------------------------------------------------------------------
    # 查找数据包
    # ------------------------------------------------------------------
    def show_find_bar(self) -> None:
        self.find_bar.setVisible(True)
        self.find_edit.setFocus()
        self.find_edit.selectAll()

    def _hide_find_bar(self) -> None:
        self.find_bar.setVisible(False)
        self.find_status.setText("")

    def _find_next(self, forward: bool) -> None:
        text = self.find_edit.text()
        mode = self.find_mode_combo.currentText()
        try:
            matcher = build_matcher(text, mode)
        except ValueError as exc:
            self.find_status.setText(str(exc))
            self.find_status.setStyleSheet("color: #c62828;")
            return
        total = self.packet_model.rowCount()
        if total == 0:
            self.find_status.setText("没有可搜索的数据包")
            self.find_status.setStyleSheet("color: #c62828;")
            return
        current = self.table.currentIndex().row()
        if current < 0:
            current = -1 if forward else total
        step = 1 if forward else -1
        for offset in range(1, total + 1):
            row = (current + step * offset) % total
            record = self.packet_model.record_at(row)
            if record is not None and matcher(record):
                index = self.packet_model.index(row, 0)
                self.table.setCurrentIndex(index)
                self.table.scrollTo(index, QAbstractItemView.PositionAtCenter)
                self.find_status.setText(f"匹配：#{record.number}")
                self.find_status.setStyleSheet("color: #1b6e3a;")
                return
        self.find_status.setText("未找到匹配项")
        self.find_status.setStyleSheet("color: #c62828;")

    # ------------------------------------------------------------------
    # TLS 密钥日志与 HTTP 对象导出
    # ------------------------------------------------------------------
    def on_load_keylog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "加载 TLS 密钥日志", "", "密钥日志 (*.log *.txt);;所有文件 (*.*)"
        )
        if not path:
            return
        self._set_keylog(path)

    def _set_keylog(self, path: str) -> None:
        try:
            keylog = load_keylog(path)
        except Exception as exc:
            QMessageBox.critical(self, "加载失败", f"无法读取密钥日志：{exc}")
            return
        if keylog.count == 0:
            QMessageBox.warning(self, "密钥日志为空", "文件中未解析到有效的密钥条目。")
            return
        self._keylog = keylog
        self._keylog_path = path
        self.audit.record("load_keylog", path, keys=keylog.count)
        self.status_bar.showMessage(f"已加载 TLS 密钥日志：{path}（{keylog.count} 条密钥）", 5000)
        if self._current_follow_flow is not None:
            self._render_follow(self._current_follow_flow)

    def on_clear_keylog(self) -> None:
        self._keylog = None
        self._keylog_path = None
        self.status_bar.showMessage("已清除 TLS 密钥日志", 3000)

    def on_toggle_name_resolution(self, checked: bool) -> None:
        self.packet_model.resolver_enabled = bool(checked)
        self.table.viewport().update()
        if self._current_record is not None:
            self._show_record_detail(self._current_record)
        self.status_bar.showMessage(f"名称解析：{'已开启' if checked else '已关闭'}", 3000)

    def on_toggle_redact(self, checked: bool) -> None:
        self._redact_enabled = bool(checked)
        if self._current_follow_flow is not None:
            self._render_follow(self._current_follow_flow)
        self.status_bar.showMessage(
            f"脱敏模式：{'已开启（显示/导出时隐藏 Cookie、Authorization、Token 等）' if checked else '已关闭'}",
            4000,
        )

    def on_edit_coloring_rules(self) -> None:
        dialog = ColoringDialog(self.packet_model.export_coloring_rules(), self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        rules = dialog.rules()
        self.packet_model.set_coloring_rules(rules)
        invalid = self.packet_model.coloring_invalid_rules()
        if invalid:
            detail = "；".join(f"{rule.name}: {rule.error}" for rule in invalid)
            QMessageBox.warning(self, "着色规则", f"以下规则表达式无效，已忽略：\n{detail}")
        self.status_bar.showMessage(f"已更新着色规则（{len(rules)} 条）", 3000)

    def _apply_columns(self) -> None:
        for index, spec in enumerate(self.packet_model.visible_columns()):
            self.table.setColumnWidth(index, max(30, int(spec.width)))
        self._fit_columns()

    def _fit_columns(self) -> None:
        """按可用宽度自适应调整各列宽度：固定列不足时优先压缩，最后一列填满剩余空间，避免横向滚动条。"""
        columns = self.packet_model.visible_columns()
        if not columns:
            return
        available = self.table.viewport().width()
        if available <= 80:
            return
        if len(columns) == 1:
            self.table.setColumnWidth(0, max(60, available))
            return
        fixed = columns[:-1]
        last = columns[-1]
        min_map = {"number": 40, "time": 78, "source": 92, "destination": 92, "protocol": 54, "length": 46}
        min_widths = [min(min_map.get(spec.field, 52), max(30, int(spec.width))) for spec in fixed]
        widths = [max(30, int(spec.width)) for spec in fixed]
        last_min = 120 if last.field == "info" else 64
        if sum(widths) + last_min > available:
            fixed_budget = max(available - last_min, 0)
            total = sum(widths) or 1
            if total > fixed_budget:
                scale = fixed_budget / total
                widths = [max(min_widths[index], int(width * scale)) for index, width in enumerate(widths)]
        for index, width in enumerate(widths):
            self.table.setColumnWidth(index, width)
        last_width = max(last_min, available - sum(widths))
        self.table.setColumnWidth(len(columns) - 1, last_width)

    def on_edit_columns(self) -> None:
        dialog = ColumnsDialog(self.packet_model.export_columns(), self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        specs = dialog.columns()
        if not any(col.visible for col in specs):
            QMessageBox.warning(self, "列配置", "至少需要保留一列可见列。")
            return
        try:
            save_columns(specs)
        except OSError as exc:
            self.status_bar.showMessage(f"保存列配置失败：{exc}", 4000)
        self.packet_model.set_columns(specs)
        self._apply_columns()
        self.status_bar.showMessage(
            f"已更新列配置（{sum(1 for col in specs if col.visible)} 列可见）", 3000
        )

    # ------------------------------------------------------------------
    # 会话自动保存与崩溃恢复
    # ------------------------------------------------------------------
    def _on_autosave_tick(self) -> None:
        if not self.engine.running or not self.engine.records:
            return
        count = len(self.engine.records)
        if count == self._autosave_last_count:
            return
        if self.autosave.snapshot(self.engine.records):
            self._autosave_last_count = count

    def _check_autosave_recovery(self) -> None:
        if not self.autosave.exists():
            return
        size_kb = self.autosave.size() / 1024.0
        answer = QMessageBox.question(
            self,
            "恢复上次会话",
            f"检测到上次未正常结束的抓包会话快照（{size_kb:.1f} KB）。\n是否恢复该会话？",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.Yes,
        )
        if answer == QMessageBox.Yes:
            self._start_file_load(self.autosave.path)
        else:
            self.autosave.clear()

    def on_export_http_objects(self) -> None:
        objects = extract_http_objects(self.engine.tracker.flows.values())
        if not objects:
            QMessageBox.information(self, "导出 HTTP 对象", "当前会话中没有可导出的 HTTP 响应正文。")
            return
        dialog = HttpObjectsDialog(objects, self, redact=self._redact_enabled)
        dialog.exec()
        if dialog.exported_paths:
            self.audit.record("export_http_objects", f"{len(dialog.exported_paths)} objects", redacted=self._redact_enabled)

    def on_export_har(self) -> None:
        flows = list(self.engine.tracker.flows.values())
        path, _ = QFileDialog.getSaveFileName(
            self, "导出 HAR 文件", "capture.har", "HAR 文件 (*.har);;所有文件 (*.*)"
        )
        if not path:
            return
        if not path.lower().endswith(".har"):
            path += ".har"
        try:
            count = save_har(flows, path, redact=self._redact_enabled)
        except Exception as exc:
            QMessageBox.critical(self, "导出 HAR 失败", f"无法写入 HAR 文件：{exc}")
            return
        self.audit.record("export_har", path, entries=count, redacted=self._redact_enabled)
        if count == 0:
            QMessageBox.information(self, "导出 HAR", "当前会话中没有可导出的 HTTP 请求/响应。")
            return
        QMessageBox.information(self, "导出完成", f"已导出 {count} 个 HTTP 条目到：\n{path}")

    def on_copy_curl(self) -> None:
        flow = self._selected_flow()
        if flow is None and self._current_record is not None:
            flow = self.engine.find_flow(self._current_record)
        if flow is None:
            QMessageBox.information(self, "复制 curl 命令", "请先选择会话或属于 HTTP 流的数据包。")
            return
        commands = build_curl_commands(flow, redact=self._redact_enabled)
        if not commands:
            QMessageBox.information(self, "复制 curl 命令", "所选会话中没有可转换的 HTTP 请求。")
            return
        text = "\n".join(commands)
        QApplication.clipboard().setText(text)
        self.status_bar.showMessage(f"已复制 {len(commands)} 条 curl 命令到剪贴板", 4000)

    # ------------------------------------------------------------------
    # 显示过滤器
    # ------------------------------------------------------------------
    def on_apply_filter(self) -> None:
        expression = self.display_filter_edit.text().strip()
        if not expression:
            self.packet_model.set_filter(None)
            self.display_filter_edit.setStyleSheet("")
            self.filter_status.setText("显示全部数据包")
            self.filter_status.setStyleSheet("color: #555;")
            return
        try:
            compiled = compile_filter(expression)
        except FilterSyntaxError as exc:
            self.display_filter_edit.setStyleSheet("border: 1px solid #c62828;")
            self.filter_status.setText(f"语法错误：{exc}")
            self.filter_status.setStyleSheet("color: #c62828;")
            return
        self.display_filter_edit.setStyleSheet("")
        self.packet_model.set_filter(compiled)
        visible = self.packet_model.rowCount()
        total = self.packet_model.total_count
        self.filter_status.setText(f"匹配 {visible} / {total} 个数据包")
        self.filter_status.setStyleSheet("color: #1b6e3a;")
        self.detail_tree.clear()
        self.hex_view.clear()
        self._current_record = None
        self._current_raw = b""

    def on_clear_filter(self) -> None:
        self.display_filter_edit.clear()
        self.on_apply_filter()

    # ------------------------------------------------------------------
    # 详情与字节高亮
    # ------------------------------------------------------------------
    def on_selection_changed(self, current: QModelIndex, previous: QModelIndex) -> None:
        if not current.isValid():
            return
        record = self.packet_model.record_at(current.row())
        if record is None:
            return
        self._current_record = record
        self._current_raw = record.raw
        self._show_record_detail(record)

    def _show_record_detail(self, record: PacketRecord) -> None:
        self.detail_tree.clear()
        timestamp = datetime.fromtimestamp(record.timestamp).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        frame_children = [
            FieldNode("Frame Number", str(record.number)),
            FieldNode("Arrival Time", timestamp),
            FieldNode("Frame Length", f"{record.length} bytes"),
            FieldNode("Captured Length", f"{len(record.raw)} bytes"),
            FieldNode("Protocols", ":".join(record.layers)),
            FieldNode("Source", record.source),
            FieldNode("Destination", record.destination),
            FieldNode("Info", record.info),
        ]
        if self.packet_model.resolver_enabled:
            resolved = self.name_resolver.annotate(record)
            for key, label in (
                ("source_name", "源主机名"),
                ("destination_name", "目的主机名"),
                ("source_service", "源服务"),
                ("destination_service", "目的服务"),
                ("source_vendor", "源 MAC 厂商"),
                ("destination_vendor", "目的 MAC 厂商"),
            ):
                if resolved.get(key):
                    frame_children.append(FieldNode(label, resolved[key]))
        frame_node = FieldNode(
            "Frame",
            f"{record.number}: {record.length} bytes on wire, {len(record.raw)} bytes captured",
            0,
            len(record.raw),
            frame_children,
        )
        self.detail_tree.addTopLevelItem(self._build_tree_item(frame_node))
        for node in record.tree:
            self.detail_tree.addTopLevelItem(self._build_tree_item(node))
        if record.expert:
            expert_node = FieldNode("Expert Info", f"{len(record.expert)} 条", -1, 0)
            for item in record.expert:
                expert_node.children.append(FieldNode(item.severity, item.message, -1, 0))
            self.detail_tree.addTopLevelItem(self._build_tree_item(expert_node))
        self.detail_tree.expandAll()
        self.hex_view.setPlainText(format_hexdump(record.raw))
        self.hex_view.setExtraSelections([])
        self.hex_view.moveCursor(QTextCursor.Start)

    def _build_tree_item(self, node: FieldNode) -> QTreeWidgetItem:
        text = node.name + (f": {node.value}" if node.value != "" else "")
        item = QTreeWidgetItem([text])
        item.setData(0, Qt.UserRole, (node.offset, node.length))
        for child in node.children:
            item.addChild(self._build_tree_item(child))
        return item

    def _on_tree_item_changed(self, current: Optional[QTreeWidgetItem], previous: Optional[QTreeWidgetItem]) -> None:
        if current is None:
            self.hex_view.setExtraSelections([])
            return
        data = current.data(0, Qt.UserRole)
        if not data:
            self.hex_view.setExtraSelections([])
            return
        offset, length = data
        self._highlight_bytes(int(offset), int(length))

    def _highlight_bytes(self, offset: int, length: int) -> None:
        if offset < 0 or length <= 0 or not self._current_raw:
            self.hex_view.setExtraSelections([])
            return
        total = len(self._current_raw)
        start = max(0, min(offset, total - 1))
        end = max(start, min(offset + length - 1, total - 1))
        doc = self.hex_view.document()
        s_line, s_col = divmod(start, 16)
        e_line, e_col = divmod(end, 16)
        s_block = doc.findBlockByNumber(s_line)
        e_block = doc.findBlockByNumber(e_line)
        if not s_block.isValid() or not e_block.isValid():
            self.hex_view.setExtraSelections([])
            return
        s_pos = s_block.position() + 10 + s_col * 3
        e_pos = e_block.position() + 10 + e_col * 3 + 2
        max_pos = max(doc.characterCount() - 1, 0)
        s_pos = max(0, min(s_pos, max_pos))
        e_pos = max(s_pos, min(e_pos, max_pos))
        selection = QTextEdit.ExtraSelection()
        cursor = QTextCursor(doc)
        cursor.setPosition(s_pos)
        cursor.setPosition(e_pos, QTextCursor.KeepAnchor)
        selection.cursor = cursor
        selection.format.setBackground(QColor("#ffe082"))
        selection.format.setForeground(QColor("#000000"))
        self.hex_view.setExtraSelections([selection])
        self.hex_view.setTextCursor(cursor)

    # ------------------------------------------------------------------
    # 会话/流
    # ------------------------------------------------------------------
    def _on_tab_changed(self, index: int) -> None:
        widget = self.tabs.widget(index)
        if widget is self.conv_tab and self._conv_dirty:
            self._refresh_conversations()
        elif widget is self.expert_tab and self._expert_dirty:
            self._refresh_expert_table()
        elif widget is self.stats_tab:
            self._detail_stats_tick = 0
            self._detail_stats_text = ""
            self._detail_stats_record_count = -1
            self._refresh_stats()

    def _refresh_conversations(self) -> None:
        rows = self.engine.conversations()
        self.conv_table.blockSignals(True)
        self.conv_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            values = [
                str(row["stream"]),
                str(row["proto"]),
                str(row["client"]),
                str(row["server"]),
                str(row["packets"]),
                str(row["bytes"]),
                f"{row['duration']:.3f}",
                _format_rate(row["bps"]),
                str(row["retrans"]),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column in (0, 4, 5, 6, 8):
                    item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                if column == 0:
                    item.setData(Qt.UserRole, row["key"])
                self.conv_table.setItem(row_index, column, item)
        self.conv_table.blockSignals(False)
        self.conv_table.resizeColumnsToContents()
        self._conv_dirty = False

    def _selected_flow(self) -> Optional[Flow]:
        row = self.conv_table.currentRow()
        if row < 0:
            return None
        item = self.conv_table.item(row, 0)
        if item is None:
            return None
        key = item.data(Qt.UserRole)
        if not key:
            return None
        return self.engine.tracker.flow_by_key(key)

    def _render_follow(self, flow: Flow) -> None:
        mode = "hex" if self.follow_mode_combo.currentText() == "Hex" else "ascii"
        proto_label = flow.proto + (f" / {flow.app_protocol}" if flow.app_protocol else "")
        self.follow_title.setText(
            f"流 {flow.stream_id} [{proto_label}]   {flow.client_label} ↔ {flow.server_label}"
        )
        result = follow_stream(flow, mode, keylog=self._keylog)
        events = result.events
        edit = self.follow_view
        edit.clear()
        cursor = edit.textCursor()
        cursor.movePosition(QTextCursor.Start)
        if result.note:
            grey = QTextCharFormat()
            grey.setForeground(QColor("#777777"))
            cursor.insertText(f"[{result.note}]\n", grey)
        if not events:
            grey = QTextCharFormat()
            grey.setForeground(QColor("#777777"))
            cursor.insertText("（没有可显示的应用层载荷）", grey)
            self._current_follow_flow = flow
            return
        for direction, text in events:
            if self._redact_enabled:
                text = redact_text(text)
            fmt = QTextCharFormat()
            fmt.setForeground(QColor("#1565c0") if direction == "C" else QColor("#2e7d32"))
            prefix = "[C] " if direction == "C" else "[S] "
            cursor.insertText(prefix + text + ("\n" if not text.endswith("\n") else ""), fmt)
        edit.moveCursor(QTextCursor.End)
        self._current_follow_flow = flow

    def on_follow_selected(self) -> None:
        flow = self._selected_flow()
        if flow is None:
            QMessageBox.information(self, "跟踪流", "请先在会话列表中选择一个会话。")
            return
        self._render_follow(flow)

    def on_follow_current_packet(self) -> None:
        record = self._current_record
        if record is None:
            QMessageBox.information(self, "跟踪流", "请先在数据包列表中选择一个数据包。")
            return
        flow = self.engine.find_flow(record)
        if flow is None:
            QMessageBox.information(self, "跟踪流", "当前数据包不属于 TCP/UDP 会话。")
            return
        self._render_follow(flow)

    def _on_follow_mode_changed(self, _text: str) -> None:
        if self._current_follow_flow is not None:
            self._render_follow(self._current_follow_flow)

    def on_only_this_conversation(self) -> None:
        flow = self._selected_flow()
        if flow is None and self._current_record is not None:
            flow = self.engine.find_flow(self._current_record)
        if flow is None:
            QMessageBox.information(self, "仅看此会话", "请先选择会话，或选中一个属于 TCP/UDP 会话的数据包。")
            return
        prefix = "tcp" if flow.proto == "TCP" else "udp"
        self.display_filter_edit.setText(f"{prefix}.stream == {flow.stream_id}")
        self.on_apply_filter()

    # ------------------------------------------------------------------
    # 专家信息
    # ------------------------------------------------------------------
    def _refresh_expert_table(self) -> None:
        self.expert_table.setRowCount(len(self.expert_entries))
        for row_index, (number, severity, message) in enumerate(self.expert_entries):
            items = [QTableWidgetItem(str(number)), QTableWidgetItem(severity), QTableWidgetItem(message)]
            items[0].setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            if severity == "Error":
                color = QColor("#b71c1c")
            elif severity == "Warning":
                color = QColor("#7a4f00")
            else:
                color = QColor("#555555")
            items[1].setForeground(color)
            for column, item in enumerate(items):
                self.expert_table.setItem(row_index, column, item)
        self._expert_dirty = False

    def _on_expert_clicked(self, row: int, column: int) -> None:
        item = self.expert_table.item(row, 0)
        if item is None:
            return
        try:
            number = int(item.text())
        except ValueError:
            return
        self._jump_to_packet(number)

    def _jump_to_packet(self, number: int) -> None:
        row = self.packet_model.row_for_number(number)
        if row is None:
            self.status_bar.showMessage(f"数据包 #{number} 被当前显示过滤器隐藏，请先清除过滤。", 3000)
            return
        index = self.packet_model.index(row, 0)
        self.table.setCurrentIndex(index)
        self.table.scrollTo(index, QAbstractItemView.PositionAtCenter)

    # ------------------------------------------------------------------
    # 抓包与文件操作
    # ------------------------------------------------------------------
    def on_start(self) -> None:
        label = self.iface_combo.currentText()
        raw = self.iface_map.get(label)
        if not raw:
            QMessageBox.warning(self, "无法开始", "请先选择一个有效的网卡。")
            return
        if self.worker is not None:
            QMessageBox.information(self, "请稍候", "正在加载文件，请等待完成或清空后再开始抓包。")
            return
        self.autosave.clear()
        self._autosave_last_count = 0
        success, error = self.engine.start(
            raw,
            self.filter_edit.text().strip(),
            promisc=self.promisc_check.isChecked(),
        )
        if not success:
            QMessageBox.critical(self, "无法开始抓包", error)
            return
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self._refresh_readiness()

    def on_stop(self) -> None:
        self.engine.stop()
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)

    def _cancel_worker(self) -> None:
        worker = self.worker
        if worker is not None:
            worker.cancel()
            worker.wait(3000)
            self.worker = None
        self.load_status.setText("")
        if not self.engine.running:
            self.start_btn.setEnabled(True)
        self.open_btn.setEnabled(True)

    def on_clear(self) -> None:
        self._cancel_worker()
        self.engine.clear()
        self.autosave.clear()
        self._autosave_last_count = 0
        self._clear_view()
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self._refresh_stats()

    def on_open(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "打开抓包文件",
            "",
            "抓包文件 (*.pcap *.pcapng *.cap);;pcap 文件 (*.pcap *.cap);;pcapng 文件 (*.pcapng);;所有文件 (*.*)",
        )
        if not path:
            return
        self._start_file_load(path)

    def _start_file_load(self, path: str) -> None:
        if self.worker is not None:
            return
        try:
            is_recovery = os.path.abspath(path) == os.path.abspath(self.autosave.path)
        except Exception:
            is_recovery = False
        if not is_recovery:
            self.autosave.clear()
            self._autosave_last_count = 0
        self.engine.stop()
        self.engine.clear()
        self._clear_view()
        self._status_after_clear_ui()
        self._loading_name = os.path.basename(path)
        worker = FileLoadWorker(path, self)
        worker.batchReady.connect(self._on_load_batch)
        worker.progress.connect(self._on_load_progress)
        worker.finishedLoad.connect(self._on_load_finished)
        self.worker = worker
        self.open_btn.setEnabled(False)
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(False)
        self.load_status.setText(f"正在加载 {self._loading_name} …")
        worker.start()

    def _status_after_clear_ui(self) -> None:
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self._refresh_stats()

    def _on_load_batch(self, records: List[PacketRecord]) -> None:
        if self.sender() is not self.worker:
            return
        self.engine.append_loaded(records)
        self._append_records(records)
        self._scroll_to_bottom_if_following()

    def _on_load_progress(self, position: int, size: int) -> None:
        if self.sender() is not self.worker:
            return
        percent = (position / size * 100.0) if size > 0 else 0.0
        self.load_status.setText(
            f"正在加载 {self._loading_name} {percent:.0f}%（{position / 1e6:.1f}/{size / 1e6:.1f} MB）"
        )

    def _on_load_finished(self, count: int, error: str, tracker: object) -> None:
        if self.sender() is not self.worker:
            return
        self.engine.finish_loaded(tracker)  # type: ignore[arg-type]
        self.worker = None
        self.load_status.setText("")
        self.open_btn.setEnabled(True)
        self.start_btn.setEnabled(True)
        self._refresh_stats()
        if error:
            QMessageBox.critical(self, "打开文件失败", error)
            return
        self.autosave.clear()
        self._autosave_last_count = 0
        self.status_bar.showMessage(f"已加载 {count} 个数据包（{self._loading_name}）", 5000)
        if count == 0:
            QMessageBox.information(self, "完成", "文件中没有可读取的数据包。")

    def on_save(self) -> None:
        path, selected = QFileDialog.getSaveFileName(
            self,
            "保存抓包文件",
            "",
            "pcapng 文件 (*.pcapng);;pcap 文件 (*.pcap)",
        )
        if not path:
            return
        lower = path.lower()
        if not lower.endswith((".pcap", ".pcapng", ".cap")):
            path += ".pcap" if "pcap 文件" in selected else ".pcapng"
        success, error = self.engine.save_pcap(path)
        if not success:
            QMessageBox.critical(self, "保存失败", error)
            return
        QMessageBox.information(self, "完成", f"已保存 {len(self.engine.records)} 个数据包到：\n{path}")

    def on_demo(self) -> None:
        self.engine.generate_demo(20)
        self._refresh_stats()

    # ------------------------------------------------------------------
    # SQL 分析
    # ------------------------------------------------------------------
    def on_run_sql(self) -> None:
        sql = self.sql_edit.toPlainText()
        try:
            columns, rows = self.analytics.query(sql, limit=1000)
        except Exception as exc:
            QMessageBox.warning(self, "SQL 执行失败", str(exc))
            return
        model = SqlResultModel(self)
        model.set_data(columns, rows)
        self.sql_result.setModel(model)
        self.sql_result.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self._sql_columns = list(columns)
        self._sql_rows = list(rows)
        self.sql_status.setText(f"返回 {len(rows)} 行（最多显示 1000 行）")

    def on_sql_filter(self) -> None:
        """把 SQL 查询结果中的 no/frame.number 列转换为显示过滤器。"""
        if not self._sql_rows:
            QMessageBox.information(self, "按结果过滤", "请先执行 SQL 查询。")
            return
        lower_columns = [str(column).lower() for column in self._sql_columns]
        column_index = None
        for candidate in ("no", "frame.number", "number", "#"):
            if candidate in lower_columns:
                column_index = lower_columns.index(candidate)
                break
        if column_index is None:
            QMessageBox.information(
                self, "按结果过滤", "查询结果需包含 no 或 frame.number 列（例如 SELECT no FROM packets ...）。"
            )
            return
        numbers: List[int] = []
        for row in self._sql_rows:
            try:
                numbers.append(int(row[column_index]))
            except (TypeError, ValueError):
                continue
        unique = list(dict.fromkeys(numbers))
        if not unique:
            QMessageBox.information(self, "按结果过滤", "查询结果的 no 列中没有有效的数据包编号。")
            return
        if len(unique) > 200:
            QMessageBox.warning(self, "按结果过滤", f"结果包含 {len(unique)} 个数据包，超过 200 个，请缩小查询范围。")
            return
        expression = " || ".join(f"frame.number == {number}" for number in unique)
        self.display_filter_edit.setText(expression)
        self.on_apply_filter()

    def on_sql_save_db(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "保存 DuckDB 分析库", "analysis.duckdb", "DuckDB 数据库 (*.duckdb);;所有文件 (*.*)"
        )
        if not path:
            return
        if not path.lower().endswith(".duckdb"):
            path += ".duckdb"
        try:
            self.analytics.save_to_file(path)
        except Exception as exc:
            QMessageBox.critical(self, "保存失败", f"无法保存 DuckDB 分析库：{exc}")
            return
        self.audit.record("save_duckdb", path, packets=self.analytics.count)
        QMessageBox.information(
            self, "保存完成", f"已保存 {self.analytics.count} 条数据包记录及相关表到：\n{path}"
        )

    def closeEvent(self, event) -> None:
        self._cancel_worker()
        self.engine.stop()
        self.autosave.clear()
        self.analytics.close()
        event.accept()
