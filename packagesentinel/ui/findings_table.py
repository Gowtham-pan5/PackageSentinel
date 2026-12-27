"""Findings viewer: package, source file, line number, behavior, severity, evidence."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QHeaderView, QLabel, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget

COLUMNS = ["Package", "File", "Line", "Reported behavior", "Severity", "Evidence / code snippet"]
SEVERITY_BG = {
    "critical": "#F6C8C8", "high": "#F9DCD2", "medium": "#FCEBC6", "low": "#DCEFE0", "info": "#E6EAEF",
}


class FindingsTable(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        self.empty_label = QLabel("No findings recorded for this package.")
        self.empty_label.setStyleSheet("color:#5B6878; padding:8px;")
        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.Stretch)
        header.setSectionResizeMode(5, QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(True)
        layout.addWidget(self.empty_label)
        layout.addWidget(self.table)
        self.table.hide()

    def load(self, package: str, findings: list[dict]):
        if not findings:
            self.table.hide()
            self.empty_label.show()
            return
        self.empty_label.hide()
        self.table.show()
        self.table.setRowCount(len(findings))
        for row, f in enumerate(findings):
            line = f.get("line_number")
            values = [
                package, f.get("file_path", ""), str(line) if line else "-",
                f.get("title", "") + ((" - " + f["description"]) if f.get("description") else ""),
                str(f.get("severity", "info")).upper(),
                f.get("code_snippet", "") or "(no snippet captured)",
            ]
            severity_key = str(f.get("severity", "info")).lower()
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setFlags(item.flags() & ~Qt.ItemIsEditable)
                if col == 4:
                    item.setBackground(QColor(SEVERITY_BG.get(severity_key, SEVERITY_BG["info"])))
                self.table.setItem(row, col, item)
            self.table.resizeRowToContents(row)
