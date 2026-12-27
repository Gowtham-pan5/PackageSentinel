"""Color-coded verdict badge: ALLOW (green) / REVIEW (yellow) / BLOCK (red) / INCOMPLETE (grey)."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

COLORS = {
    "ALLOW": ("#1E7A3F", "#E6F4EA"),
    "REVIEW": ("#8A6400", "#FFF3CC"),
    "BLOCK": ("#8E1F1F", "#FBE4E4"),
    "INCOMPLETE": ("#4A5260", "#E7E9EC"),
}


class VerdictBadge(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.decision_label = QLabel("NO ANALYSIS YET")
        self.reason_label = QLabel("")
        self.reason_label.setWordWrap(True)
        self.decision_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.decision_label)
        layout.addWidget(self.reason_label)
        self.set_state("INCOMPLETE", "No analysis has been run yet.", score=None)

    def set_state(self, decision: str, reason: str, score: int | None):
        decision = (decision or "INCOMPLETE").upper()
        fg, bg = COLORS.get(decision, COLORS["INCOMPLETE"])
        score_text = f" - {score}/100" if score is not None else ""
        self.decision_label.setText(f"{decision}{score_text}")
        self.decision_label.setStyleSheet(
            f"background:{bg}; color:{fg}; font-size:20px; font-weight:800; "
            f"padding:10px 14px; border-radius:8px; border:1px solid {fg};"
        )
        self.reason_label.setText(reason)
        self.reason_label.setStyleSheet(f"color:{fg}; font-size:11px; padding:2px 4px;")
