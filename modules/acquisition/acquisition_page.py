"""Module 13: Evidence Acquisition, Hashing, Working Copy & Chain of Custody."""

from __future__ import annotations

import uuid
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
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
from app.models.forensic_models import EvidenceItemModel
from app.security.forensic_security import calculate_file_hashes, create_working_copy
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader


class AcquisitionPage(QWidget):
    """Evidence intake, cryptographic hashing, working copy creation, and Chain of Custody."""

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
                "Evidence Acquisition & Preservation",
                "Register forensic images, RAM dumps, logs, and artifacts with SHA-256/MD5/SHA-1 hashing and Chain of Custody.",
                badge_text="Read-Only Working Copies",
                badge_type="success",
            )
        )

        self.tabs = QTabWidget()

        # Tab 1: Import & Register Evidence
        t_imp = QWidget()
        til = QVBoxLayout(t_imp)
        card = CardFrame()
        form = QFormLayout(card)
        form.setContentsMargins(16, 14, 16, 14)

        path_row = QHBoxLayout()
        self.ed_path = QLineEdit()
        self.ed_path.setPlaceholderText("Select evidence file (DD/RAW/E01, PCAP, memory dump, log, SQLite, binary, image)...")
        btn_browse = QPushButton("Browse...")
        btn_browse.clicked.connect(self._browse_file)
        path_row.addWidget(self.ed_path, 1)
        path_row.addWidget(btn_browse)

        self.ed_type = QComboBox()
        self.ed_type.addItems([
            "Disk Image (RAW/DD/E01)",
            "Memory Dump (RAM/AVML/LiME)",
            "Linux Root / Artifact Directory",
            "Network Capture (PCAP/PCAPNG)",
            "Browser Profile / SQLite DB",
            "Linux Log File",
            "Executable / Binary / Malware Sample",
            "Document / Image / Media",
        ])
        self.ed_desc = QLineEdit()
        self.ed_desc.setPlaceholderText("Evidence description (e.g., Suspect laptop /dev/sda image)")
        self.ed_by = QLineEdit("Lead Investigator")
        self.ed_tags = QLineEdit()
        self.ed_tags.setPlaceholderText("Comma-separated tags (e.g., linux, ext4, primary)")
        self.chk_working = QCheckBox("Create read-only working copy in isolated case directory (Recommended)")
        self.chk_working.setChecked(True)

        form.addRow("Source File*:", path_row)
        form.addRow("Evidence Type:", self.ed_type)
        form.addRow("Description:", self.ed_desc)
        form.addRow("Acquired By:", self.ed_by)
        form.addRow("Tags:", self.ed_tags)
        form.addRow("", self.chk_working)

        btn_register = QPushButton("Register, Hash & Preserve Evidence")
        btn_register.setObjectName("PrimaryButton")
        btn_register.clicked.connect(self._register_evidence)
        form.addRow("", btn_register)
        til.addWidget(card)

        # Evidence Inventory Table
        inv_bar = QHBoxLayout()
        lbl_inv = QLabel("Registered Evidence Items (Active Case)")
        lbl_inv.setObjectName("SectionHeader")
        btn_verify = QPushButton("Re-Verify Selected Hash")
        btn_verify.clicked.connect(self._reverify_selected)
        inv_bar.addWidget(lbl_inv, 1)
        inv_bar.addWidget(btn_verify)
        til.addLayout(inv_bar)

        self.tbl_evidence = ForensicTable(
            ["Evidence ID", "Name", "Type", "Size (Bytes)", "SHA-256", "MD5", "Verified", "Working Copy"]
        )
        self.tbl_evidence.itemSelectionChanged.connect(self._sync_selected_ev_id)
        til.addWidget(self.tbl_evidence, 1)
        self.tabs.addTab(t_imp, "Evidence Intake & Verification")

        # Tab 2: Chain of Custody
        t_coc = QWidget()
        tcl = QVBoxLayout(t_coc)
        coc_row = QHBoxLayout()
        self.ed_coc_ev = QLineEdit()
        self.ed_coc_ev.setPlaceholderText("Evidence ID (e.g. EV-...)")
        self.ed_coc_action = QLineEdit()
        self.ed_coc_action.setPlaceholderText("Action (e.g., Transferred to Lab Workstation)")
        self.ed_coc_to = QLineEdit()
        self.ed_coc_to.setPlaceholderText("Transfer To")
        btn_coc = QPushButton("Record Custody Transfer")
        btn_coc.setObjectName("PrimaryButton")
        btn_coc.clicked.connect(self._add_custody)
        coc_row.addWidget(self.ed_coc_ev, 1)
        coc_row.addWidget(self.ed_coc_action, 2)
        coc_row.addWidget(self.ed_coc_to, 1)
        coc_row.addWidget(btn_coc)
        tcl.addLayout(coc_row)

        self.tbl_coc = ForensicTable(
            ["ID", "Evidence ID", "Timestamp (UTC)", "Collected By", "From", "To", "Action", "SHA-256", "Status"]
        )
        tcl.addWidget(self.tbl_coc, 1)
        self.tabs.addTab(t_coc, "Chain of Custody")

        # Tab 3: Live Acquisition Guidance
        t_live = QWidget()
        tll = QVBoxLayout(t_live)
        guide = QTextEdit()
        guide.setReadOnly(True)
        guide.setPlainText(
            "LIVE LINUX ACQUISITION GUIDELINES (PRIVILEGE & INTEGRITY)\n"
            "========================================================\n\n"
            "1. Disk / Partition Acquisition (Read-Only Source):\n"
            "   - Identify block devices: lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE,UUID\n"
            "   - Acquire RAW/DD image with hash logging:\n"
            "     sudo dd if=/dev/sdX bs=4M status=progress conv=noerror,sync | tee evidence.dd | sha256sum > evidence.dd.sha256\n"
            "   - Acquire E01 image (if ewfacquire is installed):\n"
            "     sudo ewfacquire /dev/sdX -t evidence_e01 -C CASE-001 -E EV-001\n\n"
            "2. Volatile Memory (RAM) Acquisition:\n"
            "   - Using AVML (Microsoft):\n"
            "     sudo ./avml --compress memory.lime\n"
            "   - Note: Live memory acquisition alters a small portion of RAM for the acquisition tool itself.\n"
            "     Record exact start/end timestamps and tool version in the acquisition notes.\n\n"
            "3. Never write acquired images back to the source evidence drive.\n"
        )
        tll.addWidget(guide)
        self.tabs.addTab(t_live, "Live Acquisition Reference")

        layout.addWidget(self.tabs, 1)

    def _browse_file(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(self, "Select Evidence File")
        if path_str:
            self.ed_path.setText(path_str)

    def _sync_selected_ev_id(self) -> None:
        row = self.tbl_evidence.currentRow()
        if row >= 0 and self.tbl_evidence.item(row, 0):
            self.ed_coc_ev.setText(self.tbl_evidence.item(row, 0).text())

    def _register_evidence(self) -> None:
        if not self.ctx.current_case_id:
            QMessageBox.warning(self, "No Active Case", "Please select or create an active case first.")
            return
        src = Path(self.ed_path.text().strip())
        if not src.is_file():
            QMessageBox.warning(self, "Invalid File", "Please select an existing evidence file.")
            return

        case_id = self.ctx.current_case_id
        ev_id = f"EV-{uuid.uuid4().hex[:8].upper()}"
        ev_type = self.ed_type.currentText()
        desc = self.ed_desc.text().strip()
        by = self.ed_by.text().strip() or "Lead Investigator"
        tags = self.ed_tags.text().strip()
        make_copy = self.chk_working.isChecked()

        def _work(progress_cb, is_cancelled):
            progress_cb(15, f"Hashing {src.name} (SHA-256, MD5, SHA-1)...")
            hashes = calculate_file_hashes(src, ("sha256", "md5", "sha1"))
            working_path = ""
            if make_copy:
                progress_cb(60, "Creating read-only working copy...")
                cp = create_working_copy(src, self.ctx.config.working_dir, case_id)
                working_path = str(cp)
                cp_hashes = calculate_file_hashes(cp, ("sha256",))
                verified = cp_hashes["sha256"] == hashes["sha256"]
            else:
                verified = True
            progress_cb(90, "Recording evidence & Chain of Custody...")
            item = EvidenceItemModel(
                evidence_id=ev_id,
                case_id=case_id,
                name=src.name,
                description=desc,
                source_path=str(src),
                working_path=working_path,
                evidence_type=ev_type,
                size_bytes=src.stat().st_size,
                sha256=hashes["sha256"],
                md5=hashes["md5"],
                sha1=hashes["sha1"],
                verified=verified,
                acquired_by=by,
                tags=tags,
            )
            self.ctx.db.register_evidence(item)
            return item

        self.ctx.task_manager.submit(
            module="acquisition",
            title=f"Register & Hash {src.name}",
            fn=_work,
            case_id=case_id,
            evidence_id=ev_id,
            on_finished=lambda _: self.ctx.notify_data_updated("acquisition"),
        )

    def _reverify_selected(self) -> None:
        row = self.tbl_evidence.currentRow()
        if row < 0:
            QMessageBox.information(self, "Select Evidence", "Select an evidence row to re-verify.")
            return
        ev_id = self.tbl_evidence.item(row, 0).text()
        ev = self.ctx.db.get_evidence(ev_id)
        if not ev:
            return
        target = Path(ev["working_path"] or ev["source_path"])
        if not target.is_file():
            QMessageBox.warning(self, "Missing File", f"File not found: {target}")
            return
        hashes = calculate_file_hashes(target, ("sha256",))
        match = hashes["sha256"] == ev["sha256"]
        self.ctx.db.update_evidence_verification(ev_id, match, hashes["sha256"])
        self.ctx.notify_data_updated("acquisition")
        if match:
            QMessageBox.information(self, "Integrity Verified", f"SHA-256 matches original digest:\n{hashes['sha256']}")
        else:
            QMessageBox.critical(self, "HASH MISMATCH", f"Expected: {ev['sha256']}\nActual:   {hashes['sha256']}")

    def _add_custody(self) -> None:
        if not self.ctx.current_case_id:
            return
        ev_id = self.ed_coc_ev.text().strip()
        action = self.ed_coc_action.text().strip()
        to = self.ed_coc_to.text().strip()
        if not ev_id or not action:
            return
        self.ctx.db.add_custody_entry(
            evidence_id=ev_id,
            case_id=self.ctx.current_case_id,
            action_performed=action,
            transfer_to=to,
        )
        self.ed_coc_action.clear()
        self.refresh()

    def refresh(self) -> None:
        if not self.ctx.current_case_id:
            self.tbl_evidence.populate([])
            self.tbl_coc.populate([])
            return
        items = self.ctx.db.list_evidence(self.ctx.current_case_id)
        self.tbl_evidence.populate([
            [
                e["evidence_id"],
                e["name"],
                e["evidence_type"],
                e["size_bytes"],
                e["sha256"],
                e["md5"],
                "Verified" if e["verified"] else "Mismatch",
                e["working_path"] or "(Original read-only)",
            ]
            for e in items
        ])
        coc = self.ctx.db.get_chain_of_custody(self.ctx.current_case_id)
        self.tbl_coc.populate([
            [
                c["id"],
                c["evidence_id"],
                c["event_time"][:19],
                c["collected_by"],
                c["transfer_from"],
                c["transfer_to"],
                c["action_performed"],
                (c["hash_sha256"][:16] + "...") if c["hash_sha256"] else "",
                c["verification_status"],
            ]
            for c in coc
        ])
