"""Module 14: AI Forensic Investigation Assistant — GUI Page."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.app_context import AppContext
from modules.ai_assistant.ai_service import build_offline_case_brief, query_local_llm
from ui.components.common_widgets import CardFrame, PageHeader


class AiAssistantPage(QWidget):
    """Evidence-grounded investigation assistant (Offline Mode default; local LLM optional)."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(
            PageHeader(
                "AI Investigation Assistant",
                "Summarize case evidence, explain artifacts, and search findings without fabricating conclusions.",
                badge_text="Offline-First (Zero Auto-Upload)",
                badge_type="success",
            )
        )

        ctrl = CardFrame()
        cl = QVBoxLayout(ctrl)
        cl.setContentsMargins(14, 10, 14, 10)

        r1 = QHBoxLayout()
        self.ed_query = QLineEdit()
        self.ed_query.setPlaceholderText("Ask a question or search term (e.g., ssh, ld.so.preload, SUID, 192.168)...")
        btn_ask = QPushButton("Analyze Case Evidence (Offline)")
        btn_ask.setObjectName("PrimaryButton")
        btn_ask.clicked.connect(self._run_offline)
        btn_llm = QPushButton("Query Local LLM Endpoint")
        btn_llm.clicked.connect(self._run_local_llm)
        r1.addWidget(self.ed_query, 1)
        r1.addWidget(btn_ask)
        r1.addWidget(btn_llm)
        cl.addLayout(r1)

        self.chk_consent = QCheckBox(
            "Explicit Consent: I authorize sending the summarized case context to the configured local LLM endpoint."
        )
        cl.addWidget(self.chk_consent)
        layout.addWidget(ctrl)

        self.output = QTextEdit()
        self.output.setReadOnly(True)
        self.output.setPlaceholderText("Click 'Analyze Case Evidence (Offline)' to generate an evidence-grounded brief for the active case.")
        layout.addWidget(self.output, 1)

    def _run_offline(self) -> None:
        if not self.ctx.current_case_id:
            QMessageBox.warning(self, "No Active Case", "Select an active case first.")
            return
        brief = build_offline_case_brief(self.ctx.db, self.ctx.current_case_id, self.ed_query.text().strip())
        self.output.setPlainText(brief)

    def _run_local_llm(self) -> None:
        if not self.ctx.current_case_id:
            QMessageBox.warning(self, "No Active Case", "Select an active case first.")
            return
        if not self.chk_consent.isChecked():
            QMessageBox.warning(
                self,
                "Consent Required",
                "Please check the explicit consent box before sending case context to an LLM endpoint.",
            )
            return
        brief = build_offline_case_brief(self.ctx.db, self.ctx.current_case_id, self.ed_query.text().strip())
        endpoint = self.ctx.db.get_setting("ai_local_endpoint", self.ctx.config.ai_local_endpoint)
        model = self.ctx.db.get_setting("ai_local_model", self.ctx.config.ai_local_model)
        prompt = (
            "You are a digital forensics assistant. Using ONLY the evidence below, answer the investigator's question "
            "and clearly separate Observed Evidence from Hypothesis.\n\n"
            f"Question: {self.ed_query.text().strip() or 'Summarize key findings and next investigative steps.'}\n\n{brief}"
        )
        try:
            resp = query_local_llm(prompt, endpoint, model)
            self.output.setPlainText(f"--- Local LLM ({model}) Response ---\n{resp}\n\n--- Grounding Context ---\n{brief}")
        except Exception as exc:
            self.output.setPlainText(
                f"Local LLM endpoint unreachable ({endpoint}): {exc}\n\n"
                f"Falling back to Offline Evidence-Grounded Brief:\n\n{brief}"
            )
