from __future__ import annotations

import os
import sys
from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFormLayout, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QPushButton, QTextEdit, QVBoxLayout, QWidget,
)

from packagesentinel.client import PackageSentinelClient


class ScanWorker(QThread):
    finished_report = Signal(dict, str, str)
    failed = Signal(str)

    def __init__(self, api_url: str, token: str, ecosystem: str, package: str, version: str):
        super().__init__()
        self.api_url, self.token = api_url, token
        self.ecosystem, self.package, self.version = ecosystem, package, version

    def run(self):
        try:
            client = PackageSentinelClient(self.api_url, self.token, timeout=720)
            report = client.analyze(self.ecosystem, self.package, self.version or None, run_sandbox=True)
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
        self.resize(900, 650)
        self.worker = None
        root = QWidget()
        layout = QVBoxLayout(root)
        heading = QLabel("PackageSentinel")
        heading.setStyleSheet("font-size: 26px; font-weight: 700; color: #17304f;")
        sub = QLabel("Version-aware npm and PyPI package security analysis")
        sub.setStyleSheet("color: #66788a;")
        layout.addWidget(heading)
        layout.addWidget(sub)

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
        self.scan_button = QPushButton("Pause & analyse in sandbox")
        self.scan_button.clicked.connect(self.start_scan)
        self.health_button = QPushButton("Check worker")
        self.health_button.clicked.connect(self.check_health)
        buttons.addWidget(self.scan_button)
        buttons.addWidget(self.health_button)
        layout.addLayout(buttons)

        self.status = QLabel("Ready. Package installation tests execute only in the remote isolated sandbox.")
        self.status.setWordWrap(True)
        self.status.setStyleSheet("padding: 10px; background: #edf3f8; border-radius: 6px;")
        layout.addWidget(self.status)
        self.output = QTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output, 1)
        footer = QLabel("Research prototype: not a guarantee of safety. Missing eBPF or dependency coverage results in REVIEW.")
        footer.setStyleSheet("color: #66788a; font-size: 11px;")
        layout.addWidget(footer)
        self.setCentralWidget(root)

    def check_health(self):
        try:
            data = PackageSentinelClient(self.api_url.text(), self.token.text()).health()
            self.output.append("Worker health: " + str(data))
            self.status.setText("Analysis worker reachable. Docker and eBPF availability are shown in the worker response.")
        except Exception as exc:
            QMessageBox.warning(self, "Worker unavailable", str(exc))

    def start_scan(self):
        package = self.package.text().strip()
        if not package:
            QMessageBox.warning(self, "Package required", "Enter a PyPI or npm package name.")
            return
        self.scan_button.setEnabled(False)
        self.status.setText("Installation paused. The package is being analysed in the isolated sandbox. This may take several minutes.")
        self.worker = ScanWorker(self.api_url.text().strip(), self.token.text(), self.ecosystem.currentText(), package, self.version.text().strip())
        self.worker.finished_report.connect(self.show_report)
        self.worker.failed.connect(self.show_error)
        self.worker.start()

    def show_report(self, report: dict, pdf_path: str, json_path: str):
        self.scan_button.setEnabled(True)
        self.status.setText(f"Decision: {report['decision']} | Risk: {report['risk_score']}/100 | Complete: {report['analysis_complete']}\nPDF saved: {pdf_path}")
        self.output.setPlainText(
            f"Package: {report['ecosystem']}:{report['package']}\n"
            f"Release: {report.get('previous_version') or 'N/A'} -> {report['candidate_version']}\n"
            f"Decision: {report['decision']} ({report['risk_score']}/100)\n\n"
            f"Findings:\n" + "\n".join(
                f"- [{f['severity'].upper()}] {f['title']} | {f['file_path']}:{f.get('line_number') or '-'}\n  {f['description']}\n  Code: {f.get('code_snippet','')}"
                for f in report.get("findings", [])
            ) + "\n\nLimitations:\n" + "\n".join(f"- {x}" for x in report.get("limitations", []))
        )
        QMessageBox.information(self, "Analysis complete", f"Decision: {report['decision']}\nPDF report: {pdf_path}\nJSON evidence: {json_path}\n\nThis prototype does not install packages on the Windows host.")

    def show_error(self, message: str):
        self.scan_button.setEnabled(True)
        self.status.setText("Analysis failed closed. No package was installed on this PC.")
        QMessageBox.critical(self, "Analysis failed", message)


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = MainWindow()
    window.show()
    raise SystemExit(app.exec())


if __name__ == "__main__":
    main()
