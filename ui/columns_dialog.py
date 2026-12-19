"""自定义数据包列配置对话框。"""
from __future__ import annotations

from typing import List

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from app.columns import ColumnSpec, default_columns


class ColumnsDialog(QDialog):
    """编辑数据包列：显示开关、列标题、字段名、宽度，并支持排序。"""

    def __init__(self, columns: List[ColumnSpec], parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("列配置")
        self.resize(760, 430)
        layout = QVBoxLayout(self)
        layout.addWidget(
            QLabel(
                "字段可为内置列：number / time / source / destination / protocol / length / info，"
                "或任意显示过滤器字段（如 ip.ttl、tcp.flags.syn、http.host、tls.sni、redis.command）。"
            )
        )
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["显示", "列标题", "字段", "宽度"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table.setColumnWidth(0, 50)
        self.table.setColumnWidth(1, 140)
        layout.addWidget(self.table, 1)
        for column in columns:
            self._append_row(column)

        buttons = QHBoxLayout()
        add_btn = QPushButton("添加自定义列")
        add_btn.clicked.connect(lambda: self._append_row(ColumnSpec("自定义列", "", 120, True)))
        buttons.addWidget(add_btn)
        remove_btn = QPushButton("删除选中")
        remove_btn.clicked.connect(self._remove_selected)
        buttons.addWidget(remove_btn)
        up_btn = QPushButton("上移")
        up_btn.clicked.connect(lambda: self._move_selected(-1))
        buttons.addWidget(up_btn)
        down_btn = QPushButton("下移")
        down_btn.clicked.connect(lambda: self._move_selected(1))
        buttons.addWidget(down_btn)
        reset_btn = QPushButton("恢复默认")
        reset_btn.clicked.connect(self._reset_defaults)
        buttons.addWidget(reset_btn)
        buttons.addStretch(1)
        ok_btn = QPushButton("确定")
        ok_btn.clicked.connect(self.accept)
        buttons.addWidget(ok_btn)
        cancel_btn = QPushButton("取消")
        cancel_btn.clicked.connect(self.reject)
        buttons.addWidget(cancel_btn)
        layout.addLayout(buttons)

    def _append_row(self, column: ColumnSpec) -> None:
        row = self.table.rowCount()
        self.table.insertRow(row)
        visible_item = QTableWidgetItem()
        visible_item.setFlags(visible_item.flags() | Qt.ItemIsUserCheckable)
        visible_item.setCheckState(Qt.Checked if column.visible else Qt.Unchecked)
        self.table.setItem(row, 0, visible_item)
        self.table.setItem(row, 1, QTableWidgetItem(column.title))
        self.table.setItem(row, 2, QTableWidgetItem(column.field))
        self.table.setItem(row, 3, QTableWidgetItem(str(column.width)))

    def _read_row(self, row: int) -> ColumnSpec:
        visible_item = self.table.item(row, 0)

        def text(column: int) -> str:
            item = self.table.item(row, column)
            return item.text().strip() if item is not None else ""

        field = text(2)
        title = text(1) or field or "自定义列"
        try:
            width = int(text(3) or "120")
        except ValueError:
            width = 120
        width = max(30, min(width, 2000))
        return ColumnSpec(
            title=title,
            field=field,
            width=width,
            visible=visible_item is not None and visible_item.checkState() == Qt.Checked,
        )

    def columns(self) -> List[ColumnSpec]:
        result: List[ColumnSpec] = []
        for row in range(self.table.rowCount()):
            spec = self._read_row(row)
            if spec.field:
                result.append(spec)
        return result

    def _remove_selected(self) -> None:
        rows = sorted({index.row() for index in self.table.selectionModel().selectedRows()}, reverse=True)
        for row in rows:
            self.table.removeRow(row)

    def _move_selected(self, delta: int) -> None:
        rows = {index.row() for index in self.table.selectionModel().selectedRows()}
        if len(rows) != 1:
            return
        row = next(iter(rows))
        target = row + delta
        if target < 0 or target >= self.table.rowCount():
            return
        specs = [self._read_row(index) for index in range(self.table.rowCount())]
        specs[row], specs[target] = specs[target], specs[row]
        self.table.setRowCount(0)
        for spec in specs:
            self._append_row(spec)
        self.table.selectRow(target)

    def _reset_defaults(self) -> None:
        self.table.setRowCount(0)
        for spec in default_columns():
            self._append_row(spec)
