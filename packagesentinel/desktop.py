from __future__ import annotations

import os
import sys
from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFormLayout, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QPlainTextEdit, QPushButton, QTabWidget,
    QVBoxLayout, QWidget,
)

from packagesentinel.client import PackageSentinelClient
from packagesentinel.ui.dependency_table import DependencyTable
from packagesentinel.ui.findings_table import FindingsTable
from packagesentinel.ui.history_panel import HistoryPanel
from packagesentinel.ui.verdict_badge import VerdictBadge

# Clearly-labeled sample data shown only if the user opts in; never used silently.
SAMPLE_DEPENDENCY_INVENTORY = [
    {"package": "left-pad", "version": "1.3.0", "parent": None, "analysis_status": "complete", "findings_count": 0, "verdict": "ALLOW"},
    {"package": "fast-glob", "version": "3.3.2", "parent": "left-pad", "analysis_status": "partial", "findings_count": 1, "verdict": "REVIEW"},
    {"package": "micromatch", "version": "4.0.5", "parent": "fast-glob", "analysis_status": "not_analyzed", "findings_count": 0, "verdict": "INCOMPLETE"},
]


class ScanWorker(QThread):
    finished_report = Signal(dict, str, str)
    failed = Signal(str)
    progress = Signal(str)

    def __init__(self, api_url: str, token: str, ecosystem: str, package: str, version: str):
        super().__init__()
        self.api_url, self.token = api_url, token
        self.ecosystem, self.package, self.version = ecosystem, package, version

    def run(self):
        try:
            client = PackageSentinelClient(self.api_url, self.token, timeout=720)
            self.progress.emit("Contacting analysis worker...")
            report = client.analyze(self.ecosystem, self.package, self.version or None, run_sandbox=True)
            self.progress.emit("Analysis complete. Downloading reports...")
            output_dir = Path.home() / "Documents" / "PackageSentinel Reports"
            safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in self.package)
            stem = f"PackageSentinel_{self.ecosystem}_{safe}_{report['candidate_version']}_{report['report_id']}"
            pdf = client.download_pdf(report["report_id"], output_dir / f"{stem}.pdf")
            js = client.download_json(report["report_id"], output_dir / f"{stem}.json")
            self.finished_report.emit(report, str(pdf), str(js))
        except Exception as exc:
            self.failed.emit(str(exc))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PackageSentinel")
        self.resize(1080, 760)
        self.worker = None
        self.last_report: dict | None = None
        self.sample_mode = False

        root = QWidget()
        layout = QVBoxLayout(root)

        heading = QLabel("PackageSentinel")
        heading.setStyleSheet("font-size: 24px; font-weight: 700; color: #17304f;")
        sub = QLabel("Version-aware npm and PyPI package security analysis - research prototype")
        sub.setStyleSheet("color: #66788a;")
        layout.addWidget(heading)
        layout.addWidget(sub)

        # --- connection + request form ---
        form = QFormLayout()
        self.api_url = QLineEdit(os.getenv("PACKAGESENTINEL_API_URL", "http://127.0.0.1:8765"))
        self.token = QLineEdit(os.getenv("PACKAGESENTINEL_API_TOKEN", ""))
        self.token.setEchoMode(QLineEdit.Password)
        self.ecosystem = QComboBox()
        self.ecosystem.addItems(["pypi", "npm"])
        self.package = QLineEdit()
        self.package.setPlaceholderText("e.g. requests or express")
        self.version = QLineEdit()
        self.version.setPlaceholderText("Optional exact version; blank uses latest")
        form.addRow("Analysis API", self.api_url)
        form.addRow("API token", self.token)
        form.addRow("Ecosystem", self.ecosystem)
        form.addRow("Package", self.package)
        form.addRow("Version", self.version)
        layout.addLayout(form)

        buttons = QHBoxLayout()
        self.scan_button = QPushButton("Analyse in sandbox")
        self.scan_button.clicked.connect(self.start_scan)
        self.health_button = QPushButton("Check worker")
        self.health_button.clicked.connect(self.check_health)
        self.sample_button = QPushButton("Load labeled sample data")
        self.sample_button.setToolTip("Shows clearly-labeled sample data for demoing the UI without a live worker.")
        self.sample_button.clicked.connect(self.load_sample)
        buttons.addWidget(self.scan_button)
        buttons.addWidget(self.health_button)
        buttons.addWidget(self.sample_button)
        layout.addLayout(buttons)

        # --- progress / status ---
        self.status = QLabel("Ready. Package installation tests execute only in the remote isolated sandbox.")
        self.status.setWordWrap(True)
        self.status.setStyleSheet("padding: 8px; background: #edf3f8; border-radius: 6px;")
        layout.addWidget(self.status)

        # --- verdict banner ---
        self.verdict_badge = VerdictBadge()
        layout.addWidget(self.verdict_badge)

        # --- tabbed results ---
        self.tabs = QTabWidget()
        self.dependency_table = DependencyTable()
        self.findings_table = FindingsTable()
        self.summary_view = QPlainTextEdit()
        self.summary_view.setReadOnly(True)
        self.history_panel = HistoryPanel(client_factory=self._make_client)
        self.history_panel.open_requested.connect(self.open_from_history)

        self.tabs.addTab(self.summary_view, "Summary")
        self.tabs.addTab(self.dependency_table, "Dependency inventory")
        self.tabs.addTab(self.findings_table, "Findings")
        self.tabs.addTab(self.history_panel, "Report history")
        layout.addWidget(self.tabs, 1)

        footer = QLabel(
            "Research prototype: not a guarantee of safety. Missing eBPF or dependency coverage results in "
            "REVIEW or INCOMPLETE, never a silently-upgraded ALLOW."
        )
        footer.setStyleSheet("color: #66788a; font-size: 11px;")
        layout.addWidget(footer)
        self.setCentralWidget(root)

    # -- helpers -----------------------------------------------------------
    def _make_client(self) -> PackageSentinelClient:
        return PackageSentinelClient(self.api_url.text().strip(), self.token.text())

    def check_health(self):
        try:
            data = self._make_client().health()
            self.summary_view.setPlainText("Worker health: " + str(data))
            self.status.setText("Analysis worker reachable. Docker and eBPF availability are shown in the Summary tab.")
        except Exception as exc:
            QMessageBox.warning(self, "Worker unavailable", str(exc))

    def start_scan(self):
        package = self.package.text().strip()
        if not package:
            QMessageBox.warning(self, "Package required", "Enter a PyPI or npm package name.")
            return
        self.sample_mode = False
        self.scan_button.setEnabled(False)
        self.status.setText("Installation paused. The package is being analysed in the isolated sandbox. This may take several minutes.")
        self.verdict_badge.set_state("INCOMPLETE", "Analysis in progress...", score=None)
        self.worker = ScanWorker(self.api_url.text().strip(), self.token.text(), self.ecosystem.currentText(), package, self.version.text().strip())
        self.worker.progress.connect(self.status.setText)
        self.worker.finished_report.connect(self.show_report)
        self.worker.failed.connect(self.show_error)
        self.worker.start()

    def show_report(self, report: dict, pdf_path: str, json_path: str):
        self.scan_button.setEnabled(True)
        self.last_report = report
        self._render_report(report, pdf_path=pdf_path, json_path=json_path, sample=False)
        self.history_panel.refresh()

    def show_error(self, message: str):
        self.scan_button.setEnabled(True)
        self.status.setText("Analysis failed closed. No package was installed on this PC.")
        self.verdict_badge.set_state("INCOMPLETE", f"Analysis failed: {message}", score=None)
        QMessageBox.critical(self, "Analysis failed", message)

    def load_sample(self):
        self.sample_mode = True
        sample_report = {
            "report_id": "SAMPLE-0000", "created_at": "(sample data, not a real analysis)",
            "ecosystem": self.ecosystem.currentText() or "npm",
            "package": self.package.text().strip() or "example-package",
            "previous_version": "1.2.2", "candidate_version": "1.2.3",
            "decision": "REVIEW", "risk_score": 42, "risk_label": "MEDIUM",
            "analysis_complete": False,
            "dependency_inventory": SAMPLE_DEPENDENCY_INVENTORY,
            "findings": [{
                "title": "Network connection to non-standard port", "severity": "high",
                "file_path": "lib/install.js", "line_number": 18, "source": "runtime",
                "description": "Candidate release opens a socket not present in the previous release.",
                "code_snippet": "net.connect(6667, '203.0.113.7')",
            }],
            "limitations": ["This is sample data loaded for UI demonstration; it does not reflect any real package."],
        }
        self._render_report(sample_report, pdf_path=None, json_path=None, sample=True)
        self.status.setText("Showing labeled SAMPLE DATA, not a real analysis result.")

    def open_from_history(self, report_id: str):
        try:
            client = self._make_client()
            report = client.download_json(report_id, Path.home() / "Documents" / "PackageSentinel Reports" / f"{report_id}.json")
            import json
            report = json.loads(Path(report).read_text(encoding="utf-8"))
        except Exception as exc:
            QMessageBox.critical(self, "Could not open report", str(exc))
            return
        self.sample_mode = False
        self.tabs.setCurrentWidget(self.summary_view)
        self._render_report(report, pdf_path=None, json_path=None, sample=False)

    def _render_report(self, report: dict, pdf_path: str | None, json_path: str | None, sample: bool):
        decision = report.get("decision", "INCOMPLETE")
        from packagesentinel.reporting.pdf_report import VERDICT_REASON
        reason = VERDICT_REASON.get(decision, "No reasoning available.")
        self.verdict_badge.set_state(decision, reason, report.get("risk_score"))

        prefix = "[SAMPLE DATA] " if sample else ""
        self.summary_view.setPlainText(
            f"{prefix}Package: {report.get('ecosystem')}:{report.get('package')}\n"
            f"Release: {report.get('previous_version') or 'N/A'} -> {report.get('candidate_version')}\n"
            f"Decision: {decision} ({report.get('risk_score')}/100) | analysis_complete={report.get('analysis_complete')}\n"
            + (f"PDF saved: {pdf_path}\n" if pdf_path else "")
            + "\nLimitations:\n" + "\n".join(f"- {x}" for x in report.get("limitations", []))
        )
        self.dependency_table.load(report.get("dependency_inventory") or [], sample=sample)
        self.findings_table.load(report.get("package", ""), report.get("findings") or [])

        if pdf_path:
            QMessageBox.information(
                self, "Analysis complete",
                f"Decision: {decision}\nPDF report: {pdf_path}\nJSON evidence: {json_path}\n\n"
                "This prototype does not install packages on the Windows host.",
            )


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = MainWindow()
    window.show()
    raise SystemExit(app.exec())


if __name__ == "__main__":
    main()
