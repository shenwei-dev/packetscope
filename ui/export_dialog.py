"""HTTP 对象导出对话框。"""
from __future__ import annotations

from typing import List

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from app.export_objects import HttpObject, save_http_objects
from app.privacy import redact_body


class HttpObjectsDialog(QDialog):
    """列出会话中提取到的 HTTP 响应正文，并支持导出选中/全部对象。"""

    def __init__(self, objects: List[HttpObject], parent=None, redact: bool = False) -> None:
        super().__init__(parent)
        self.objects = objects
        self.redact = redact
        self.exported_paths: List[str] = []
        self.setWindowTitle("HTTP 对象导出")
        self.resize(860, 480)
        layout = QVBoxLayout(self)
        self.summary = QLabel(f"共发现 {len(objects)} 个 HTTP 响应正文对象")
        layout.addWidget(self.summary)

        self.table = QTableWidget(len(objects), 6)
        self.table.setHorizontalHeaderLabels(["流", "状态", "主机", "路径", "类型", "大小（字节）"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        for row, obj in enumerate(objects):
            values = [
                str(obj.stream),
                str(obj.status_code or "-"),
                obj.host or "-",
                obj.uri or obj.filename,
                obj.content_type or "未知",
                str(obj.size),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column in (0, 1, 5):
                    item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                self.table.setItem(row, column, item)
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.selectAll()
        layout.addWidget(self.table, 1)

        buttons = QHBoxLayout()
        self.export_selected_btn = QPushButton("导出选中对象")
        self.export_selected_btn.clicked.connect(lambda: self._export(True))
        buttons.addWidget(self.export_selected_btn)
        self.export_all_btn = QPushButton("导出全部对象")
        self.export_all_btn.clicked.connect(lambda: self._export(False))
        buttons.addWidget(self.export_all_btn)
        buttons.addStretch(1)
        close_btn = QPushButton("关闭")
        close_btn.clicked.connect(self.accept)
        buttons.addWidget(close_btn)
        layout.addLayout(buttons)

    def _export(self, only_selected: bool) -> None:
        if only_selected:
            rows = sorted({index.row() for index in self.table.selectionModel().selectedRows()})
        else:
            rows = list(range(len(self.objects)))
        if not rows:
            QMessageBox.information(self, "导出对象", "请先选择要导出的对象。")
            return
        directory = QFileDialog.getExistingDirectory(self, "选择导出目录")
        if not directory:
            return
        try:
            selected = [self.objects[row] for row in rows]
            if self.redact:
                from dataclasses import replace

                redacted = []
                for obj in selected:
                    new_body = redact_body(obj.body, obj.content_type)
                    redacted.append(replace(obj, body=new_body, size=len(new_body)))
                selected = redacted
            saved = save_http_objects(selected, directory)
        except Exception as exc:
            QMessageBox.critical(self, "导出失败", f"写入文件失败：{exc}")
            return
        self.exported_paths.extend(saved)
        self.summary.setText(f"已导出 {len(saved)} 个对象到 {directory}")
        QMessageBox.information(self, "导出完成", f"已导出 {len(saved)} 个对象到：\n{directory}")
