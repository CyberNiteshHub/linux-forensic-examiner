"""System, Hardware, Installed Software, Processes, Drivers, Network State, and Trash Page."""

from __future__ import annotations

import csv
import html
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QPageLayout, QPageSize, QPdfWriter, QTextDocument
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.app_context import AppContext
from app.security.forensic_security import calculate_file_hashes, sanitize_filename
from modules.system_triage.triage_service import (
    collect_full_system_info,
    collect_installed_software,
    collect_kernel_drivers,
    collect_live_network_state,
    collect_running_processes,
    collect_trash_files,
)
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader, export_multi_section_report


class SystemOverviewPage(QWidget):
    """Comprehensive Linux OS, Hardware, Apps, Drivers, Processes, Sockets & Trash viewer."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._data: dict = {}
        self._build_ui()
        self.ctx.data_updated.connect(self._on_external_update)
        self._on_external_update("full_triage")

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(
            PageHeader(
                "System, Software, Drivers & Trash",
                "Collect OS/kernel, uptime/boot, CPU/RAM/disk, installed apps, running processes, kernel drivers, sockets, and Trash files.",
                badge_text="One-Click Live Triage",
                badge_type="success",
            )
        )

        ctrl = CardFrame()
        cl = QHBoxLayout(ctrl)
        cl.setContentsMargins(14, 10, 14, 10)
        btn_scan = QPushButton("Auto-Scan This Linux System")
        btn_scan.setObjectName("AutoButton")
        btn_scan.clicked.connect(self.run_scan)

        self.ed_filter = QLineEdit()
        self.ed_filter.setPlaceholderText("Filter installed apps, processes, drivers, or trash...")
        self.ed_filter.textChanged.connect(self._render)

        btn_export = QPushButton("Export Report (PDF / HTML / CSV / JSON)")
        btn_export.clicked.connect(self._export)

        btn_recover = QPushButton("Recover Selected Deleted File")
        btn_recover.clicked.connect(self._recover_selected_trash)

        cl.addWidget(btn_scan)
        cl.addWidget(self.ed_filter, 1)
        cl.addWidget(btn_recover)
        cl.addWidget(btn_export)
        layout.addWidget(ctrl)

        self.tabs = QTabWidget()
        self.tbl_sys = ForensicTable(["Property", "Value"])
        self.tbl_apps = ForensicTable(["Package Manager", "Application / Package", "Version", "Arch"])
        self.tbl_procs = ForensicTable(["PID", "PPID", "UID", "Process Name", "Command Line"])
        self.tbl_drivers = ForensicTable(["Kernel Driver / Module", "Size (Bytes)", "Ref Count", "Used By", "State"])
        self.tbl_net = ForensicTable(["Kind", "Name / Endpoint", "State", "MAC / Peer", "Details"])
        self.tbl_trash = ForensicTable(["User", "Deleted File", "Original Path", "Deletion Date", "Size (B)", "SHA-256"])
        self.tbl_trash.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)

        self.tabs.addTab(self.tbl_sys, "OS, Hardware && Boot")
        self.tabs.addTab(self.tbl_apps, "Installed Applications")
        self.tabs.addTab(self.tbl_procs, "Running Processes")
        self.tabs.addTab(self.tbl_drivers, "Kernel Drivers")
        self.tabs.addTab(self.tbl_net, "Interfaces && Sockets")
        self.tabs.addTab(self.tbl_trash, "Trash / Deleted Files")
        layout.addWidget(self.tabs, 1)

    def run_scan(self) -> None:
        def _work(progress_cb, is_cancelled):
            progress_cb(15, "Collecting OS, CPU, RAM, and boot info...")
            sys_info = collect_full_system_info()
            progress_cb(35, "Enumerating installed applications...")
            apps = collect_installed_software()
            progress_cb(55, "Reading running processes & kernel drivers...")
            procs = collect_running_processes()
            drivers = collect_kernel_drivers()
            progress_cb(75, "Inspecting network interfaces & sockets...")
            net = collect_live_network_state()
            progress_cb(90, "Scanning user Trash / deleted files...")
            trash = collect_trash_files()
            return {
                "system_info": sys_info,
                "apps": apps,
                "processes": procs,
                "drivers": drivers,
                "network_state": net,
                "trash": trash,
            }

        def _done(res: dict) -> None:
            self.load_data(res)
            if hasattr(self.ctx, "triage_cache"):
                self.ctx.triage_cache["system_overview"] = res
            if self.ctx.current_case_id:
                self.ctx.db.record_analysis_result(
                    self.ctx.current_case_id,
                    "system_overview",
                    f"Scanned system: {len(res['apps'])} apps, {len(res['processes'])} procs, {len(res['drivers'])} drivers, {len(res['trash'])} trash items",
                    res,
                )

        self.ctx.task_manager.submit("system_overview", "Full Linux System Triage", _work, case_id=self.ctx.current_case_id, on_finished=_done)

    def load_data(self, res: dict) -> None:
        self._data = res
        self._render()

    def _on_external_update(self, source: str) -> None:
        if source in ("bundle_import", "full_triage") and hasattr(self.ctx, "triage_cache"):
            if "system_overview" in self.ctx.triage_cache:
                self.load_data(self.ctx.triage_cache["system_overview"])

    def _render(self) -> None:
        q = self.ed_filter.text().strip().lower()
        sys_info = self._data.get("system_info", {})
        self.tbl_sys.populate([[k, v] for k, v in sys_info.items()])

        self.tbl_apps.populate([
            [a["manager"], a["name"], a["version"], a["arch"]]
            for a in self._data.get("apps", [])
            if not q or q in (a["name"] + a["version"]).lower()
        ])
        self.tbl_procs.populate([
            [p["pid"], p["ppid"], p["uid"], p["name"], p["cmdline"]]
            for p in self._data.get("processes", [])
            if not q or q in (p["name"] + p["cmdline"]).lower()
        ])
        self.tbl_drivers.populate([
            [d["module"], d["size_bytes"], d["ref_count"], d["used_by"], d["state"]]
            for d in self._data.get("drivers", [])
            if not q or q in d["module"].lower()
        ])
        self.tbl_net.populate([
            [n["kind"], n["name"], n["state"], n["mac"], n["details"]]
            for n in self._data.get("network_state", [])
            if not q or q in (n["name"] + n["details"]).lower()
        ])
        self.tbl_trash.populate([
            [t["user"], t["name"], t["original_path"], t["deletion_date"], t["size_bytes"], t["sha256"]]
            for t in self._data.get("trash", [])
            if not q or q in (t["name"] + t["original_path"]).lower()
        ])

    def _export(self) -> None:
        sys_info = self._data.get("system_info", {})
        subtitle = (
            f"Host: {sys_info.get('hostname', 'Unknown')} | "
            f"OS: {sys_info.get('distro', 'Unknown')} | "
            f"Kernel: {sys_info.get('kernel_release', 'Unknown')}"
        )
        kpis = [
            ("Installed Apps", len(self._data.get("apps", []))),
            ("Processes", len(self._data.get("processes", []))),
            ("Kernel Drivers", len(self._data.get("drivers", []))),
            ("Sockets/Ifaces", len(self._data.get("network_state", []))),
            ("Trash Files", len(self._data.get("trash", []))),
        ]
        sections = [
            ("sys", "OS, Hardware & Boot", self.tbl_sys),
            ("apps", "Installed Applications", self.tbl_apps),
            ("procs", "Running Processes", self.tbl_procs),
            ("drivers", "Kernel Drivers", self.tbl_drivers),
            ("net", "Interfaces & Sockets", self.tbl_net),
            ("trash", "Trash / Deleted Files", self.tbl_trash),
        ]
        export_multi_section_report(
            self,
            "Linux Forensic Examiner — System Investigation Report",
            subtitle,
            kpis,
            sections,
            "linux_system_report",
        )

    def _recover_selected_trash(self) -> None:
        if self.tabs.currentWidget() is not self.tbl_trash:
            self.tabs.setCurrentWidget(self.tbl_trash)
        selected_rows = sorted({idx.row() for idx in self.tbl_trash.selectionModel().selectedRows()})
        if not selected_rows:
            QMessageBox.information(
                self,
                "Select Deleted File(s)",
                "Select one or more rows (Ctrl+Click / Shift+Click) in 'Trash / Deleted Files' to recover.",
            )
            return

        if len(selected_rows) == 1:
            dest_dir = QFileDialog.getExistingDirectory(self, "Select Recovery Destination Folder")
            if not dest_dir:
                return
            target_dir = Path(dest_dir)
        else:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            target_dir = self.ctx.config.extracted_dir / "recovered_trash" / f"Recovered_Trash_{stamp}"
            target_dir.mkdir(parents=True, exist_ok=True)

        recovered_lines: list[str] = []
        skipped: list[str] = []
        local_paths = {entry["trash_path"] for entry in collect_trash_files()}
        for row in selected_rows:
            fname = self.tbl_trash.item(row, 1).text()
            orig_path = self.tbl_trash.item(row, 2).text()
            match = next(
                (t for t in self._data.get("trash", []) if t["name"] == fname and t["original_path"] == orig_path),
                None,
            )
            if not match or match.get("_bundle_imported") or match["trash_path"] not in local_paths:
                skipped.append(fname)
                continue
            src = Path(match["trash_path"])
            if src.is_symlink() or not src.exists():
                skipped.append(fname)
                continue
            out_path = target_dir / sanitize_filename(src.name, "recovered_file")
            counter = 1
            while out_path.exists():
                out_path = target_dir / f"{out_path.stem}_{counter}{out_path.suffix}"
                counter += 1
            if src.is_dir():
                shutil.copytree(src, out_path, symlinks=True)
                sha_info = "Directory"
            else:
                shutil.copy2(src, out_path)
                sha = calculate_file_hashes(out_path, ("sha256",))["sha256"]
                sha_info = f"SHA-256: {sha[:16]}..."
            self.ctx.db.append_audit_log("TRASH_RECOVERED", f"Recovered {src} -> {out_path}", self.ctx.current_case_id)
            recovered_lines.append(f"- {out_path.name} ({sha_info})")

        summary = f"Recovered {len(recovered_lines)} item(s) into:\n{target_dir}\n\n" + "\n".join(recovered_lines[:15])
        if len(recovered_lines) > 15:
            summary += f"\n... and {len(recovered_lines) - 15} more."
        if skipped:
            summary += f"\n\nSkipped (no verified local Trash payload): {', '.join(skipped)}"
        summary += "\n\nOpen the recovery folder now?"
        if QMessageBox.question(self, "Recovery Complete", summary) == QMessageBox.StandardButton.Yes:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(target_dir)))
