"""生成 PySide6 界面截图（离屏渲染），输出到 docs/screenshot.png。"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication

from ui.pyside_window import MainWindow

OUTPUT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "docs",
    "screenshot.png",
)


def run() -> None:
    app = QApplication.instance() or QApplication(sys.argv)
    for font_path in (
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyhbd.ttc",
        r"C:\Windows\Fonts\segoeui.ttf",
    ):
        if os.path.exists(font_path):
            QFontDatabase.addApplicationFont(font_path)
    app.setFont(QFont("Microsoft YaHei UI", 9))

    window = MainWindow()
    window.resize(1400, 860)
    window.show()
    window.on_demo()
    loop = QEventLoop()
    QTimer.singleShot(400, loop.quit)
    loop.exec()
    app.processEvents()

    # 选中 HTTP 数据包以展示协议树与十六进制高亮
    target_row = 0
    for row in range(window.packet_model.rowCount()):
        record = window.packet_model.record_at(row)
        if record is not None and record.protocol == "HTTP":
            target_row = row
            break
    window.table.setCurrentIndex(window.packet_model.index(target_row, 0))
    window.tabs.setCurrentIndex(0)
    app.processEvents()

    os.makedirs(os.path.dirname(OUTPUT), exist_ok=True)
    pixmap = window.grab()
    pixmap.save(OUTPUT)
    print("SCREENSHOT:", OUTPUT, pixmap.width(), pixmap.height())
    window.close()


if __name__ == "__main__":
    run()
