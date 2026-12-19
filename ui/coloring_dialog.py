"""着色规则编辑对话框。"""
from __future__ import annotations

from typing import List

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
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

from app.coloring import ColoringRule, default_rules


class ColoringDialog(QDialog):
    """以表格方式编辑着色规则：启用、名称、过滤表达式、前景色、背景色。"""

    def __init__(self, rules: List[ColoringRule], parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("着色规则")
        self.resize(820, 420)
        layout = QVBoxLayout(self)
        layout.addWidget(
            QLabel("按从上到下顺序匹配，第一条命中的规则生效；颜色留空表示使用默认颜色（十六进制如 #1b6e3a）。")
        )
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["启用", "名称", "过滤表达式", "前景色", "背景色"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.table.setColumnWidth(0, 46)
        self.table.setColumnWidth(1, 120)
        layout.addWidget(self.table, 1)
        for rule in rules:
            self._append_row(rule)

        buttons = QHBoxLayout()
        add_btn = QPushButton("添加规则")
        add_btn.clicked.connect(lambda: self._append_row(ColoringRule("新规则", "", "", "")))
        buttons.addWidget(add_btn)
        remove_btn = QPushButton("删除选中")
        remove_btn.clicked.connect(self._remove_selected)
        buttons.addWidget(remove_btn)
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

    def _append_row(self, rule: ColoringRule) -> None:
        row = self.table.rowCount()
        self.table.insertRow(row)
        enabled_item = QTableWidgetItem()
        enabled_item.setFlags(enabled_item.flags() | Qt.ItemIsUserCheckable)
        enabled_item.setCheckState(Qt.Checked if rule.enabled else Qt.Unchecked)
        self.table.setItem(row, 0, enabled_item)
        self.table.setItem(row, 1, QTableWidgetItem(rule.name))
        self.table.setItem(row, 2, QTableWidgetItem(rule.expression))
        for column, color in ((3, rule.foreground), (4, rule.background)):
            item = QTableWidgetItem(color)
            if color and QColor(color).isValid():
                item.setBackground(QColor(color))
            self.table.setItem(row, column, item)

    def rules(self) -> List[ColoringRule]:
        result: List[ColoringRule] = []
        for row in range(self.table.rowCount()):
            enabled_item = self.table.item(row, 0)
            def text(col: int) -> str:
                item = self.table.item(row, col)
                return item.text().strip() if item is not None else ""
            name = text(1) or f"规则 {row + 1}"
            expression = text(2)
            if not expression:
                continue
            result.append(
                ColoringRule(
                    name=name,
                    expression=expression,
                    foreground=text(3),
                    background=text(4),
                    enabled=enabled_item is not None and enabled_item.checkState() == Qt.Checked,
                )
            )
        return result

    def _remove_selected(self) -> None:
        rows = sorted({index.row() for index in self.table.selectionModel().selectedRows()}, reverse=True)
        for row in rows:
            self.table.removeRow(row)

    def _reset_defaults(self) -> None:
        self.table.setRowCount(0)
        for rule in default_rules():
            self._append_row(rule)
