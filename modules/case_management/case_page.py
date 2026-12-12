"""Module 15: Case Management & Investigation Workspace."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.app_context import AppContext
from app.models.forensic_models import CaseModel, CaseStatus
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader


class NewCaseDialog(QDialog):
    """Dialog to create or edit an investigation case."""

    def __init__(self, existing: dict | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Edit Case" if existing else "Create New Investigation Case")
        self.resize(500, 380)
        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.ed_id = QLineEdit(existing["case_id"] if existing else f"CASE-{uuid.uuid4().hex[:8].upper()}")
        if existing:
            self.ed_id.setReadOnly(True)
        self.ed_title = QLineEdit(existing["title"] if existing else "")
        self.ed_type = QComboBox()
        self.ed_type.addItems([
            "Linux Incident / Intrusion",
            "Disk & Filesystem Forensics",
            "Malware & Persistence Investigation",
            "User Activity & Insider Threat",
            "Network & Log Forensics",
            "General Digital Forensics",
        ])
        if existing and existing.get("investigation_type"):
            self.ed_type.setCurrentText(existing["investigation_type"])

        self.ed_inv = QLineEdit(existing["investigator_name"] if existing else "Lead Investigator")
        self.ed_org = QLineEdit(existing["investigator_org"] if existing else "")
        self.ed_status = QComboBox()
        self.ed_status.addItems([s.value for s in CaseStatus])
        if existing:
            self.ed_status.setCurrentText(existing["status"])
        self.ed_desc = QTextEdit(existing["description"] if existing else "")
        self.ed_desc.setMaximumHeight(110)

        form.addRow("Case ID:", self.ed_id)
        form.addRow("Case Title*:", self.ed_title)
        form.addRow("Investigation Type:", self.ed_type)
        form.addRow("Investigator Name:", self.ed_inv)
        form.addRow("Organization:", self.ed_org)
        form.addRow("Status:", self.ed_status)
        form.addRow("Description:", self.ed_desc)
        layout.addLayout(form)

        btns = QHBoxLayout()
        btns.addStretch()
        btn_cancel = QPushButton("Cancel")
        btn_cancel.clicked.connect(self.reject)
        btn_save = QPushButton("Save Case")
        btn_save.setObjectName("PrimaryButton")
        btn_save.clicked.connect(self._validate_and_accept)
        btns.addWidget(btn_cancel)
        btns.addWidget(btn_save)
        layout.addLayout(btns)

    def _validate_and_accept(self) -> None:
        if not self.ed_title.text().strip():
            QMessageBox.warning(self, "Validation", "Case Title is required.")
            return
        self.accept()

    def get_case(self) -> CaseModel:
        return CaseModel(
            case_id=self.ed_id.text().strip(),
            title=self.ed_title.text().strip(),
            description=self.ed_desc.toPlainText().strip(),
            investigation_type=self.ed_type.currentText(),
            investigator_name=self.ed_inv.text().strip(),
            investigator_org=self.ed_org.text().strip(),
            status=self.ed_status.currentText(),
        )


class CaseManagementPage(QWidget):
    """Complete Case Management, Notes, Export, and Tamper-Evident Audit Log page."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._build_ui()
        self.ctx.case_changed.connect(lambda _: self.refresh())
        self.ctx.data_updated.connect(lambda _: self.refresh())
        self.refresh()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(
            PageHeader(
                "Case Management & Workspace",
                "Create, isolate, archive, export, and audit digital forensic investigations.",
                badge_text="Case Isolation Active",
                badge_type="success",
            )
        )

        # Toolbar
        bar = QHBoxLayout()
        btn_new = QPushButton("+ New Case")
        btn_new.setObjectName("PrimaryButton")
        btn_new.clicked.connect(self._create_case)

        btn_open = QPushButton("Set Active Case")
        btn_open.clicked.connect(self._activate_selected)

        btn_edit = QPushButton("Edit Case")
        btn_edit.clicked.connect(self._edit_selected)

        btn_archive = QPushButton("Archive Case")
        btn_archive.clicked.connect(self._archive_selected)

        btn_export = QPushButton("Export Case Bundle (JSON)")
        btn_export.clicked.connect(self._export_case)

        btn_delete = QPushButton("Delete Case")
        btn_delete.setObjectName("DangerButton")
        btn_delete.clicked.connect(self._delete_selected)

        for b in (btn_new, btn_open, btn_edit, btn_archive, btn_export, btn_delete):
            bar.addWidget(b)
        bar.addStretch()
        layout.addLayout(bar)

        self.tabs = QTabWidget()

        # Tab 1: Cases list
        t_cases = QWidget()
        tcl = QVBoxLayout(t_cases)
        self.tbl_cases = ForensicTable(
            ["Case ID", "Title", "Type", "Investigator", "Status", "Created", "Updated"]
        )
        self.tbl_cases.doubleClicked.connect(self._activate_selected)
        tcl.addWidget(self.tbl_cases)
        self.tabs.addTab(t_cases, "Investigation Cases")

        # Tab 2: Investigator Notes
        t_notes = QWidget()
        tnl = QVBoxLayout(t_notes)
        note_form = QHBoxLayout()
        self.ed_note_title = QLineEdit()
        self.ed_note_title.setPlaceholderText("Note title...")
        self.ed_note_body = QLineEdit()
        self.ed_note_body.setPlaceholderText("Investigation observation or note...")
        btn_add_note = QPushButton("Add Note to Active Case")
        btn_add_note.setObjectName("PrimaryButton")
        btn_add_note.clicked.connect(self._add_note)
        note_form.addWidget(self.ed_note_title, 1)
        note_form.addWidget(self.ed_note_body, 2)
        note_form.addWidget(btn_add_note)
        tnl.addLayout(note_form)
        self.tbl_notes = ForensicTable(["ID", "Title", "Content", "Author", "Created"])
        tnl.addWidget(self.tbl_notes)
        self.tabs.addTab(t_notes, "Case Notes")

        # Tab 3: Audit Log
        t_audit = QWidget()
        tal = QVBoxLayout(t_audit)
        audit_bar = QHBoxLayout()
        self.lbl_audit_status = QLabel("Audit chain status: Pending check")
        btn_verify_audit = QPushButton("Verify Tamper-Evident Audit Chain")
        btn_verify_audit.setObjectName("PrimaryButton")
        btn_verify_audit.clicked.connect(self._verify_audit)
        audit_bar.addWidget(self.lbl_audit_status, 1)
        audit_bar.addWidget(btn_verify_audit)
        tal.addLayout(audit_bar)
        self.tbl_audit = ForensicTable(["ID", "Timestamp (UTC)", "Case ID", "Actor", "Action", "Details", "Entry Hash"])
        tal.addWidget(self.tbl_audit)
        self.tabs.addTab(t_audit, "Tamper-Evident Audit Log")

        layout.addWidget(self.tabs, 1)

    def _selected_case_id(self) -> str:
        row = self.tbl_cases.currentRow()
        if row < 0:
            return ""
        item = self.tbl_cases.item(row, 0)
        return item.text() if item else ""

    def _create_case(self) -> None:
        dlg = NewCaseDialog(parent=self)
        if dlg.exec():
            case = dlg.get_case()
            self.ctx.db.create_case(case)
            (self.ctx.config.cases_dir / case.case_id).mkdir(parents=True, exist_ok=True)
            self.ctx.set_current_case(case.case_id)
            self.ctx.notify_data_updated("case_management")

    def _activate_selected(self) -> None:
        cid = self._selected_case_id()
        if cid:
            self.ctx.set_current_case(cid)

    def _edit_selected(self) -> None:
        cid = self._selected_case_id() or self.ctx.current_case_id
        if not cid:
            QMessageBox.information(self, "Select Case", "Select a case to edit.")
            return
        existing = self.ctx.db.get_case(cid)
        if not existing:
            return
        dlg = NewCaseDialog(existing=existing, parent=self)
        if dlg.exec():
            updated = dlg.get_case()
            self.ctx.db.update_case(
                cid,
                title=updated.title,
                description=updated.description,
                investigation_type=updated.investigation_type,
                investigator_name=updated.investigator_name,
                investigator_org=updated.investigator_org,
                status=updated.status,
            )
            self.ctx.notify_data_updated("case_management")

    def _archive_selected(self) -> None:
        cid = self._selected_case_id()
        if not cid:
            return
        self.ctx.db.update_case(cid, status=CaseStatus.ARCHIVED.value)
        if self.ctx.current_case_id == cid:
            self.ctx.set_current_case("")
        self.ctx.notify_data_updated("case_management")

    def _delete_selected(self) -> None:
        cid = self._selected_case_id()
        if not cid:
            return
        ans = QMessageBox.question(
            self,
            "Confirm Case Deletion",
            f"Permanently delete case '{cid}' and all its database records?\nThis action is recorded in the audit log.",
        )
        if ans == QMessageBox.StandardButton.Yes:
            self.ctx.db.delete_case(cid)
            if self.ctx.current_case_id == cid:
                self.ctx.set_current_case("")
            self.ctx.notify_data_updated("case_management")

    def _export_case(self) -> None:
        cid = self._selected_case_id() or self.ctx.current_case_id
        if not cid:
            QMessageBox.information(self, "Select Case", "Select or activate a case to export.")
            return
        case_data = {
            "case": self.ctx.db.get_case(cid),
            "evidence": self.ctx.db.list_evidence(cid),
            "chain_of_custody": self.ctx.db.get_chain_of_custody(cid),
            "findings": self.ctx.db.list_findings(cid),
            "timeline": self.ctx.db.query_timeline(cid, limit=10000),
            "notes": self.ctx.db.list_notes(cid),
        }
        path_str, _ = QFileDialog.getSaveFileName(self, "Export Case JSON", f"{cid}_bundle.json", "JSON (*.json)")
        if path_str:
            Path(path_str).write_text(json.dumps(case_data, indent=2, default=str), encoding="utf-8")
            self.ctx.db.append_audit_log("CASE_EXPORTED", f"Exported case bundle to {path_str}", cid)
            QMessageBox.information(self, "Exported", f"Case bundle saved to:\n{path_str}")

    def _add_note(self) -> None:
        if not self.ctx.current_case_id:
            QMessageBox.warning(self, "No Active Case", "Please select or create an active case first.")
            return
        title = self.ed_note_title.text().strip()
        body = self.ed_note_body.text().strip()
        if not title or not body:
            return
        self.ctx.db.add_note(self.ctx.current_case_id, title, body)
        self.ed_note_title.clear()
        self.ed_note_body.clear()
        self.refresh()

    def _verify_audit(self) -> None:
        ok, count, msg = self.ctx.db.verify_audit_chain()
        self.lbl_audit_status.setText(f"{'VERIFIED' if ok else 'INTEGRITY ERROR'}: {msg} ({count} entries)")
        if ok:
            QMessageBox.information(self, "Audit Chain Verified", f"All {count} audit log entries passed SHA-256 chain verification.")
        else:
            QMessageBox.critical(self, "Audit Chain Failure", msg)

    def refresh(self) -> None:
        cases = self.ctx.db.list_cases(include_archived=True)
        self.tbl_cases.populate([
            [
                c["case_id"],
                c["title"],
                c["investigation_type"],
                c["investigator_name"],
                c["status"],
                c["created_at"][:19],
                c["updated_at"][:19],
            ]
            for c in cases
        ])
        if self.ctx.current_case_id:
            notes = self.ctx.db.list_notes(self.ctx.current_case_id)
            self.tbl_notes.populate([
                [n["id"], n["title"], n["content"], n["author"], n["created_at"][:19]]
                for n in notes
            ])
        else:
            self.tbl_notes.populate([])

        audits = self.ctx.db.get_audit_logs(limit=200)
        self.tbl_audit.populate([
            [a["id"], a["timestamp"][:19], a["case_id"], a["actor"], a["action"], a["details"], a["entry_hash"][:16] + "..."]
            for a in audits
        ])
