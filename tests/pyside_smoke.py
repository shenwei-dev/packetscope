"""PySide6 版本 GUI 与 DuckDB 分析冒烟测试。"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication

from ui.pyside_window import MainWindow


def run() -> None:
    app = QApplication.instance() or QApplication(sys.argv)
    window = MainWindow()

    def stage_one() -> None:
        window.on_demo()

    def stage_two() -> None:
        packets = window.packet_model.rowCount()
        db_count = window.analytics.count
        columns, rows = window.analytics.query(
            "SELECT protocol, COUNT(*) AS cnt FROM packets GROUP BY protocol ORDER BY cnt DESC"
        )
        print("PACKETS:", packets)
        print("DB_COUNT:", db_count)
        print("SQL_COLUMNS:", columns)
        print("SQL_ROWS:", len(rows))
        window.close()
        app.quit()

    QTimer.singleShot(300, stage_one)
    QTimer.singleShot(1200, stage_two)
    app.exec()


if __name__ == "__main__":
    run()
