"""Dependency inventory table: package, version, parent, status, findings, verdict.

Only ever renders rows actually present in `report["dependency_inventory"]`.
If the engine returned none, this shows a labeled empty state rather than
inventing data (see PACKAGESENTINEL_SAMPLE_DATA for an explicitly-labeled demo).
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QHeaderView, QLabel, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget

COLUMNS = ["Package", "Version", "Parent", "Analysis status", "Findings", "Verdict"]
VERDICT_BG = {"ALLOW": "#E6F4EA", "REVIEW": "#FFF3CC", "BLOCK": "#FBE4E4", "INCOMPLETE": "#E7E9EC"}


class DependencyTable(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        self.empty_label = QLabel(
            "No dependency inventory was returned by this analysis. "
            "This prototype currently reports direct release metadata differences only; "
            "transitive dependency resolution is not yet implemented (see docs/IMPLEMENTATION_STATUS.md)."
        )
        self.empty_label.setWordWrap(True)
        self.empty_label.setStyleSheet("color:#5B6878; padding:8px;")
        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.empty_label)
        layout.addWidget(self.table)
        self.table.hide()

    def load(self, inventory: list[dict], sample: bool = False):
        if not inventory:
            self.table.hide()
            self.empty_label.show()
            return
        self.empty_label.hide()
        self.table.show()
        self.table.setRowCount(len(inventory))
        for row, dep in enumerate(inventory):
            values = [
                dep.get("package", ""), dep.get("version", ""), dep.get("parent") or "(direct)",
                dep.get("analysis_status", "not_analyzed"), str(dep.get("findings_count", 0)),
                dep.get("verdict", "INCOMPLETE"),
            ]
            if sample:
                values[0] = f"[SAMPLE] {values[0]}"
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setFlags(item.flags() & ~Qt.ItemIsEditable)
                if col == 5:
                    bg = VERDICT_BG.get(dep.get("verdict", "INCOMPLETE"), VERDICT_BG["INCOMPLETE"])
                    item.setBackground(QColor(bg))
                self.table.setItem(row, col, item)
