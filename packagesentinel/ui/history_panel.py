"""Report history: search, list, open (reload into the viewers), export a copy."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFileDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMessageBox,
    QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

COLUMNS = ["Timestamp", "Ecosystem", "Package", "Version", "Decision", "Risk", "Report ID"]


class HistoryPanel(QWidget):
    open_requested = Signal(str)  # emits report_id

    def __init__(self, client_factory, parent=None):
        super().__init__(parent)
        self._client_factory = client_factory
        self._rows: list[dict] = []
        layout = QVBoxLayout(self)

        bar = QHBoxLayout()
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search by package name or report ID")
        self.search_box.returnPressed.connect(self.refresh)
        refresh_btn = QPushButton("Search / Refresh")
        refresh_btn.clicked.connect(self.refresh)
        bar.addWidget(self.search_box, 1)
        bar.addWidget(refresh_btn)
        layout.addLayout(bar)

        self.status_label = QLabel("No reports loaded yet.")
        self.status_label.setStyleSheet("color:#5B6878;")
        layout.addWidget(self.status_label)

        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.itemDoubleClicked.connect(self._open_selected)
        layout.addWidget(self.table)

        actions = QHBoxLayout()
        open_btn = QPushButton("Open")
        open_btn.clicked.connect(self._open_selected)
        export_btn = QPushButton("Export PDF copy...")
        export_btn.clicked.connect(self._export_selected)
        actions.addWidget(open_btn)
        actions.addWidget(export_btn)
        actions.addStretch(1)
        layout.addLayout(actions)

    def refresh(self):
        try:
            client = self._client_factory()
            self._rows = client.list_reports(query=self.search_box.text().strip() or None)
        except Exception as exc:
            QMessageBox.warning(self, "History unavailable", f"Could not load report history from the worker:\n{exc}")
            return
        self.table.setRowCount(len(self._rows))
        for row, r in enumerate(self._rows):
            values = [r.get("created_at", ""), str(r.get("ecosystem", "")).upper(), r.get("package", ""),
                      r.get("candidate_version", ""), r.get("decision", ""), str(r.get("risk_score", "")),
                      r.get("report_id", "")]
            for col, value in enumerate(values):
                self.table.setItem(row, col, QTableWidgetItem(value))
        self.status_label.setText(f"{len(self._rows)} report(s) found.")

    def _selected_report_id(self) -> str | None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._rows):
            return None
        return self._rows[row]["report_id"]

    def _open_selected(self, *_):
        report_id = self._selected_report_id()
        if not report_id:
            QMessageBox.information(self, "No selection", "Select a report row first.")
            return
        self.open_requested.emit(report_id)

    def _export_selected(self):
        report_id = self._selected_report_id()
        if not report_id:
            QMessageBox.information(self, "No selection", "Select a report row first.")
            return
        destination, _ = QFileDialog.getSaveFileName(self, "Export PDF copy", f"{report_id}.pdf", "PDF files (*.pdf)")
        if not destination:
            return
        try:
            client = self._client_factory()
            client.download_pdf(report_id, Path(destination))
        except Exception as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        QMessageBox.information(self, "Exported", f"Saved to {destination}")
