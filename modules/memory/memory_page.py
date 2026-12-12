"""Module 04: Linux Memory Forensics — GUI Page."""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGroupBox,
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
from app.models.forensic_models import FindingModel, Severity
from modules.memory.memory_service import (
    analyze_live_linux_memory,
    check_volatility_readiness,
    extract_memory_strings_and_iocs,
    identify_memory_dump,
    run_volatility_plugin,
)
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader, export_multi_section_report


class MemoryPage(QWidget):
    """Memory dump identification, Volatility 3 plugin runner, string/IOC extraction, and AVML/LiME guidance."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._native_source = ""
        self._vol_source = ""
        self._vol_export_rows: list[list[str]] = []
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        vol_ok = check_volatility_readiness(self.ctx.tool_path("vol"))["available"]
        layout.addWidget(
            PageHeader(
                "Memory Analysis",
                "Inspect live Linux RAM (/proc) OR analyze saved RAM dump files (.lime / .raw / .elf) with Volatility 3.",
                badge_text="Volatility 3 Ready" if vol_ok else "Native Mode (vol missing)",
                badge_type="success" if vol_ok else "warning",
            )
        )

        # Option A: Live System RAM (No File Needed)
        grp_live = QGroupBox("Option A: Live System RAM (No Dump File Needed)")
        gl = QHBoxLayout(grp_live)
        gl.setContentsMargins(12, 10, 12, 10)
        lbl_live = QLabel("Scan this running Linux machine's RAM, kernel regions, active processes, and loaded drivers:")
        lbl_live.setWordWrap(True)
        btn_live = QPushButton("Scan Live System RAM")
        btn_live.setObjectName("PrimaryButton")
        btn_live.clicked.connect(self._analyze_live)
        btn_exp = QPushButton("Export Report (PDF / HTML / CSV / JSON)")
        btn_exp.clicked.connect(self._export)
        gl.addWidget(lbl_live, 1)
        gl.addWidget(btn_live)
        gl.addWidget(btn_exp)
        layout.addWidget(grp_live)

        # Option B: Offline RAM Dump File
        grp_dump = QGroupBox("Option B: Offline RAM Dump File (.lime / .raw / .elf / .dmp)")
        cl = QVBoxLayout(grp_dump)
        cl.setContentsMargins(12, 10, 12, 10)

        r1 = QHBoxLayout()
        self.ed_dump = QLineEdit()
        self.ed_dump.setPlaceholderText("Select a saved RAM dump file (.lime, .raw, .elf, .dmp)...")
        btn_browse = QPushButton("Browse RAM File...")
        btn_browse.clicked.connect(self._browse)
        btn_id = QPushButton("Inspect Memory Dump")
        btn_id.setObjectName("PrimaryButton")
        btn_id.clicked.connect(self._analyze_dump)
        r1.addWidget(QLabel("Dump File:"))
        r1.addWidget(self.ed_dump, 1)
        r1.addWidget(btn_browse)
        r1.addWidget(btn_id)
        cl.addLayout(r1)

        r2 = QHBoxLayout()
        self.cmb_plugin = QComboBox()
        self.cmb_plugin.addItems([
            "linux.pslist.PsList",
            "linux.pstree.PsTree",
            "linux.lsmod.Lsmod",
            "linux.sockstat.Sockstat",
            "linux.lsof.Lsof",
            "linux.bash.Bash",
            "linux.check_syscall.Check_syscall",
        ])
        btn_vol = QPushButton("Run Volatility 3")
        btn_vol.clicked.connect(self._run_vol)
        btn_chk = QPushButton("Check Volatility && Symbols")
        btn_chk.clicked.connect(self._check_vol)
        r2.addWidget(QLabel("Deep Plugin:"))
        r2.addWidget(self.cmb_plugin, 1)
        r2.addWidget(btn_vol)
        r2.addWidget(btn_chk)
        cl.addLayout(r2)
        layout.addWidget(grp_dump)

        self.tabs = QTabWidget()

        t_meta = QWidget()
        tml = QVBoxLayout(t_meta)
        self.tbl_meta = ForensicTable(["Property", "Value"])
        self.txt_meta = QTextEdit()
        self.txt_meta.setReadOnly(True)
        self.txt_meta.setMaximumHeight(180)
        tml.addWidget(self.tbl_meta, 1)
        tml.addWidget(self.txt_meta)
        self.tabs.addTab(t_meta, "Dump Metadata && Kernel Info")

        t_ioc = QWidget()
        til = QVBoxLayout(t_ioc)
        self.tbl_iocs = ForensicTable(["Indicator Type", "Value"])
        til.addWidget(self.tbl_iocs)
        self.tabs.addTab(t_ioc, "Extracted Strings && IOCs")

        t_vol = QWidget()
        tvl = QVBoxLayout(t_vol)
        self.tbl_vol = ForensicTable(["Plugin", "Field / Record", "Value"])
        self.txt_vol = QTextEdit()
        self.txt_vol.setReadOnly(True)
        self.txt_vol.setMaximumHeight(160)
        tvl.addWidget(self.tbl_vol, 1)
        tvl.addWidget(self.txt_vol)
        self.tabs.addTab(t_vol, "Volatility 3 Output")

        t_acq = QWidget()
        tal = QVBoxLayout(t_acq)
        acq_txt = QTextEdit()
        acq_txt.setReadOnly(True)
        acq_txt.setPlainText(
            "LIVE MEMORY ACQUISITION WORKFLOW (AVML / LiME)\n"
            "==============================================\n\n"
            "1. Impact Notice: Acquiring RAM from a live Linux system loads a user-space binary (AVML)\n"
            "   or kernel module (LiME), which modifies a small portion of volatile memory.\n\n"
            "2. AVML (Recommended for x86_64 Linux):\n"
            "   sudo ./avml --compress /mnt/usb/suspect_ram.lime\n\n"
            "3. Volatility 3 Symbol Requirement:\n"
            "   Linux memory analysis requires an ISF symbol table matching the exact kernel version\n"
            "   (e.g., extracted kernel banner from the 'Dump Metadata' tab) placed in Volatility's\n"
            "   symbols/linux/ directory. Without matching symbols, Volatility cannot walk kernel structs.\n"
        )
        tal.addWidget(acq_txt)
        self.tabs.addTab(t_acq, "Acquisition && Symbol Guide")

        layout.addWidget(self.tabs, 1)

    def _browse(self) -> None:
        p, _ = QFileDialog.getOpenFileName(self, "Select Memory Dump")
        if p:
            self.ed_dump.setText(p)

    def _analyze_live(self) -> None:
        res = analyze_live_linux_memory()
        self._native_source = "Live Linux memory (/proc)"
        if self.ctx.current_case_id:
            self.ctx.db.record_analysis_result(
                self.ctx.current_case_id, "memory", "Live Linux memory and processes", res
            )
        meta_rows = [
            ["Mode", "Live Linux RAM (/proc)"],
            ["Kernel Version", res["kernel_version"]],
            ["Live Processes", str(len(res["processes"]))],
            ["Loaded Kernel Modules", str(len(res["drivers"]))],
        ]
        for line in res["meminfo"]:
            if ":" in line:
                k, v = line.split(":", 1)
                meta_rows.append([f"meminfo: {k.strip()}", v.strip()])
        self.tbl_meta.populate(meta_rows)
        self.txt_meta.setPlainText(
            f"=== LIVE LINUX MEMORY & KERNEL (/proc) ===\n"
            f"Kernel: {res['kernel_version']}\n"
            f"Live Processes: {len(res['processes'])} | Loaded Kernel Modules: {len(res['drivers'])}\n\n"
            f"--- /proc/meminfo ---\n" + "\n".join(res["meminfo"]) + "\n\n"
            f"--- /proc/iomem (first 30 regions) ---\n" + "\n".join(res["iomem"])
        )
        rows = [
            ["Live Process", f"PID={p['pid']} PPID={p['ppid']} UID={p['uid']} {p['name']}: {p['cmdline']}"]
            for p in res["processes"]
        ] + [
            ["Kernel Module", f"{d['module']} ({d['size_bytes']} B) used_by={d['used_by']}"]
            for d in res["drivers"]
        ]
        self.tbl_iocs.populate(rows)
        self.tabs.setCurrentIndex(0)

    def _analyze_dump(self) -> None:
        dump = Path(self.ed_dump.text().strip())
        if not dump.is_file():
            QMessageBox.warning(self, "Invalid File", "Select a valid memory dump file.")
            return
        case_id = self.ctx.current_case_id
        vol_path = self.ctx.tool_path("vol")

        def _work(progress_cb, is_cancelled):
            progress_cb(20, "Identifying memory dump format & kernel banners...")
            meta = identify_memory_dump(dump, vol_path=vol_path)
            progress_cb(60, "Extracting strings and IOCs from memory dump...")
            iocs = extract_memory_strings_and_iocs(dump)
            return {"meta": meta, "iocs": iocs}

        def _done(res: dict) -> None:
            self._native_source = str(dump)
            meta = res["meta"]
            iocs = res["iocs"]
            self.tbl_meta.populate([
                ["Dump File", meta["path"]],
                ["Size (Bytes)", str(meta["size_bytes"])],
                ["Format", meta["format"]],
                ["SHA-256", meta["sha256"]],
                ["Volatility 3 Available", str(meta["volatility_available"])],
                ["Kernel Banners", " | ".join(meta["kernel_banners"]) or "None detected in first 64 MB"],
            ])
            self.txt_meta.setPlainText(
                f"File: {meta['path']}\n"
                f"Size: {meta['size_bytes']} bytes\n"
                f"Format: {meta['format']}\n"
                f"SHA-256: {meta['sha256']}\n"
                f"Volatility 3 on PATH: {meta['volatility_available']}\n"
                f"Kernel Banners Found:\n  " + ("\n  ".join(meta["kernel_banners"]) or "None detected in first 64 MB")
            )
            rows = (
                [["Suspicious Path/Env", s] for s in iocs["suspicious_indicators"]]
                + [["URL", u] for u in iocs["urls"]]
                + [["IPv4", ip] for ip in iocs["ips"]]
                + [["String Sample", st] for st in iocs["sample_strings"][:60]]
            )
            self.tbl_iocs.populate(rows)
            if case_id:
                self.ctx.db.record_analysis_result(
                    case_id,
                    "memory",
                    f"Inspected {meta['format']} ({dump.name}): {len(iocs['urls'])} URLs, {len(iocs['ips'])} IPs",
                    {**meta, **iocs},
                )
                for s in iocs["suspicious_indicators"][:20]:
                    self.ctx.db.add_finding(
                        FindingModel(
                            case_id=case_id,
                            module="memory",
                            category="Memory Indicator",
                            title="Suspicious string in RAM dump",
                            description=s,
                            severity=Severity.MEDIUM.value,
                            source_ref=str(dump),
                        )
                    )
                self.ctx.notify_data_updated("memory")

        self.ctx.task_manager.submit("memory", f"Analyze memory {dump.name}", _work, case_id=case_id, on_finished=_done)

    def _run_vol(self) -> None:
        dump = Path(self.ed_dump.text().strip())
        if not dump.is_file():
            QMessageBox.warning(self, "Invalid File", "Select a valid memory dump file.")
            return
        plugin = self.cmb_plugin.currentText()
        case_id = self.ctx.current_case_id
        vol_path = self.ctx.tool_path("vol")

        def _work(progress_cb, is_cancelled):
            progress_cb(30, f"Running Volatility 3 {plugin}...")
            return run_volatility_plugin(dump, plugin, vol_path=vol_path)

        def _done(res: dict) -> None:
            self._vol_source = str(dump)
            if case_id:
                self.ctx.db.record_analysis_result(
                    case_id, "memory", f"Volatility {plugin} on {dump.name}",
                    {"dump": str(dump), **res}, status=res["status"],
                )
            self.tabs.setCurrentIndex(2)
            if res["error"]:
                self._vol_export_rows = [[plugin, "Status", res["status"]], [plugin, "Details", res["error"]]]
                self.tbl_vol.populate(self._vol_export_rows)
                self.txt_vol.setPlainText(f"Status: {res['status']}\nPlugin: {plugin}\n\n{res['error']}")
            else:
                self._vol_export_rows = [
                    [plugin, f"Row {idx}", json.dumps(item, ensure_ascii=False)]
                    for idx, item in enumerate(res["rows"], start=1)
                ]
                rows_out = []
                for idx, item in enumerate(res["rows"][:300], start=1):
                    if isinstance(item, dict):
                        summary = " | ".join(f"{k}={v}" for k, v in list(item.items())[:8])
                        rows_out.append([plugin, f"Row {idx}", summary])
                    else:
                        rows_out.append([plugin, f"Row {idx}", str(item)])
                self.tbl_vol.populate(rows_out)
                total = len(res["rows"])
                self.txt_vol.setPlainText(f"Preview shows {min(200, total)} of {total} rows.\n\n" + json.dumps(res["rows"][:200], indent=2))

        self.ctx.task_manager.submit("memory", f"Volatility {plugin}", _work, case_id=case_id, on_finished=_done)

    def _check_vol(self) -> None:
        info = check_volatility_readiness(self.ctx.tool_path("vol"))
        QMessageBox.information(
            self,
            "Volatility 3 Readiness",
            f"Available: {info['available']}\n"
            f"Command: {info['command']}\n"
            f"Linux ISF Symbol Packs Found: {info['isf_count']}\n"
            f"Samples: {', '.join(info['isf_samples']) or 'None'}\n\n"
            f"Install Command:\n{info['install_cmd']}",
        )

    def _export(self) -> None:
        kpis = [
            ("Metadata Fields", self.tbl_meta.rowCount()),
            ("IOCs / Processes", self.tbl_iocs.rowCount()),
            ("Volatility Rows", len(self._vol_export_rows)),
        ]
        sections = [
            ("meta", "Dump Metadata & Kernel Info", self.tbl_meta),
            ("iocs", "Extracted Strings, Processes & IOCs", self.tbl_iocs),
            ("vol", "Volatility 3 Output", self.tbl_vol),
        ]
        export_multi_section_report(
            self,
            "Memory Forensics Report",
            " | ".join(filter(None, (
                f"Memory inspection source: {self._native_source}" if self._native_source else "",
                f"Volatility source: {self._vol_source}" if self._vol_source else "",
            ))) or "No memory analysis has been run.",
            kpis,
            sections,
            "linux_memory_forensics_report",
            full_rows={"vol": self._vol_export_rows},
        )
