"""Investigation Dashboard displaying real-time case, evidence, task, and tool metrics."""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path
from typing import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from app.core.app_context import AppContext
from app.models.forensic_models import FindingModel, Severity, TimelineEventModel, ToolAvailability
from modules.browser.browser_service import analyze_browser_profile, discover_browser_profiles
from modules.configuration_persistence.persistence_service import analyze_linux_configuration
from modules.configuration_persistence.protected_cron import read_protected_crontabs
from modules.logs.logs_service import analyze_linux_logs, query_systemd_journal
from modules.malware.malware_service import scan_malware_and_rootkit_indicators
from modules.network.network_service import analyze_linux_network_deep
from modules.reporting.bundle_service import BundleMergeRequired, import_forensic_bundle_zip
from modules.reporting.report_data import record_triage_results, report_module
from modules.system_triage.triage_service import (
    collect_full_system_info,
    collect_installed_software,
    collect_kernel_drivers,
    collect_live_network_state,
    collect_running_processes,
    collect_trash_files,
    collect_user_media,
)
from modules.timeline.timeline_service import format_timeline_utc
from modules.usb_devices.usb_service import detect_live_usb_devices, parse_usb_artifacts
from modules.user_activity.user_activity_service import analyze_user_activity, user_activity_timeline_events
from ui.components.common_widgets import BarChartWidget, CardFrame, ForensicTable, MetricCard, PageHeader


class DashboardPage(QWidget):
    """Main forensic workstation dashboard backed by live SQLite data."""

    def __init__(self, ctx: AppContext, navigate_cb: Callable[[str], None], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self.navigate_cb = navigate_cb
        self._build_ui()
        self.ctx.case_changed.connect(lambda _: self.refresh())
        self.ctx.data_updated.connect(lambda _: self.refresh())
        self.refresh()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        outer.addWidget(scroll)

        container = QWidget()
        scroll.setWidget(container)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 16, 20, 20)
        layout.setSpacing(16)

        self.header = PageHeader(
            "Investigation Dashboard",
            "Live overview of active investigation metrics, priority alerts, timeline activity, and forensic engine readiness.",
            badge_text="Workstation Ready",
            badge_type="success",
        )
        layout.addWidget(self.header)

        # KPI Grid (all 8 cards backed by live SQLite & host metrics)
        kpi_grid = QGridLayout()
        kpi_grid.setSpacing(10)
        self.card_cases = MetricCard("Investigation Mode", "Live / Triage", "Auto-isolated SQLite workspace")
        self.card_alerts = MetricCard("Priority Alerts", "0", "0 Critical | 0 High | 0 Medium")
        self.card_findings = MetricCard("Forensic Findings", "0", "Saved finding records")
        self.card_timeline = MetricCard("Timeline Events", "0", "Saved timeline records")
        self.card_tasks = MetricCard("Analysis Tasks", "0 / 0", "Completed / Pending")
        self.card_modules = MetricCard("Active Modules", "0", "Modules with saved results")
        self.card_tools = MetricCard("External Tools", "0 / 0", "Responded to a basic check")
        self.card_audit = MetricCard("Audit Chain", "Verified", "SHA-256 tamper-evident log")

        cards = [
            self.card_cases,
            self.card_alerts,
            self.card_findings,
            self.card_timeline,
            self.card_tasks,
            self.card_modules,
            self.card_tools,
            self.card_audit,
        ]
        for idx, card in enumerate(cards):
            kpi_grid.addWidget(card, idx // 4, idx % 4)
        layout.addLayout(kpi_grid)

        # Quick Actions (Clean 2-row Grid)
        qa_card = CardFrame()
        qa_layout = QVBoxLayout(qa_card)
        qa_layout.setContentsMargins(14, 10, 14, 10)
        qa_layout.setSpacing(8)
        qa_title = QLabel("Quick Actions")
        qa_title.setObjectName("SectionHeader")
        qa_layout.addWidget(qa_title)

        qa_grid = QGridLayout()
        qa_grid.setSpacing(8)

        btn_full_scan = QPushButton("Scan This System")
        btn_full_scan.setObjectName("AutoButton")
        btn_full_scan.clicked.connect(self._run_full_system_triage)
        qa_grid.addWidget(btn_full_scan, 0, 0, 1, 2)

        btn_imp_zip = QPushButton("Open Bundle (.zip)")
        btn_imp_zip.clicked.connect(self._import_bundle)
        qa_grid.addWidget(btn_imp_zip, 0, 2)

        row0_actions = [
            ("System & Drivers", "system_overview", False),
            ("Log Analysis", "logs", False),
            ("User Activity", "user_activity", False),
            ("Browser Activity", "browser", False),
        ]
        for idx, (label, target, primary) in enumerate(row0_actions, start=3):
            btn = QPushButton(label)
            if primary:
                btn.setObjectName("PrimaryButton")
            btn.clicked.connect(lambda _=False, t=target: self.navigate_cb(t))
            qa_grid.addWidget(btn, 0, idx)

        row1_actions = [
            ("USB Devices", "usb_devices", False),
            ("Memory Analysis", "memory", False),
            ("Network Analysis", "network", False),
            ("File & Metadata", "metadata", False),
            ("Steganography", "steganography", False),
            ("Open Timeline", "timeline", False),
            ("Export / PDF / ZIP", "reporting", True),
        ]
        for idx, (label, target, primary) in enumerate(row1_actions):
            btn = QPushButton(label)
            if primary:
                btn.setObjectName("PrimaryButton")
            btn.clicked.connect(lambda _=False, t=target: self.navigate_cb(t))
            qa_grid.addWidget(btn, 1, idx)

        qa_layout.addLayout(qa_grid)
        self.chk_protected_cron = QCheckBox("Include protected cron files")
        self.chk_protected_cron.setToolTip("Kali asks for administrator approval only if the cron spool is unreadable.")
        self.chk_protected_cron.setEnabled(sys.platform == "linux")
        qa_layout.addWidget(self.chk_protected_cron)
        layout.addWidget(qa_card)

        # Tables row: Recent Forensic Findings + Recent Timeline Activity
        tables_row = QHBoxLayout()
        tables_row.setSpacing(12)

        findings_card = CardFrame()
        fl = QVBoxLayout(findings_card)
        fl.setContentsMargins(14, 10, 14, 10)
        fh = QHBoxLayout()
        f_lbl = QLabel("Recent Findings")
        f_lbl.setObjectName("SectionHeader")
        self.cmb_sev = QComboBox()
        self.cmb_sev.addItems(["All Severities", *(severity.value for severity in Severity)])
        self.cmb_sev.currentTextChanged.connect(lambda _t: self._populate_findings())
        fh.addWidget(f_lbl, 1)
        fh.addWidget(self.cmb_sev)
        fl.addLayout(fh)
        self.tbl_findings = ForensicTable(["Module", "Category", "Title", "Severity", "Timestamp"])
        self.tbl_findings.setMinimumHeight(230)
        self.tbl_findings.cellDoubleClicked.connect(self._on_finding_double_click)
        self.tbl_findings.setToolTip("Double-click a finding to open its module.")
        fl.addWidget(self.tbl_findings)
        tables_row.addWidget(findings_card, 3)

        tl_card = CardFrame()
        el = QVBoxLayout(tl_card)
        el.setContentsMargins(14, 10, 14, 10)
        e_lbl = QLabel("Recent Timeline Activity")
        e_lbl.setObjectName("SectionHeader")
        el.addWidget(e_lbl)
        self.tbl_timeline = ForensicTable(["Timestamp (UTC)", "Module", "Category", "Summary"])
        self.tbl_timeline.horizontalHeader().setSortIndicator(0, Qt.SortOrder.DescendingOrder)
        self.tbl_timeline.setMinimumHeight(230)
        self.tbl_timeline.cellDoubleClicked.connect(lambda _r, _c: self.navigate_cb("timeline"))
        self.tbl_timeline.setToolTip("Double-click an event to open the timeline.")
        el.addWidget(self.tbl_timeline)
        self.lbl_timeline_empty = QLabel("No timeline events saved in this workspace.")
        self.lbl_timeline_empty.setObjectName("PageSubtitle")
        el.addWidget(self.lbl_timeline_empty)
        tables_row.addWidget(tl_card, 2)

        layout.addLayout(tables_row)

        # Side-by-side Charts row
        charts_row = QHBoxLayout()
        charts_row.setSpacing(12)
        self.chart_modules = BarChartWidget("Findings Distribution by Forensic Module")
        self.chart_severity = BarChartWidget("Findings Distribution by Severity")
        charts_row.addWidget(self.chart_modules, 3)
        charts_row.addWidget(self.chart_severity, 2)
        layout.addLayout(charts_row)

        # System & Dependency summary
        sys_card = CardFrame()
        sl = QVBoxLayout(sys_card)
        sl.setContentsMargins(14, 10, 14, 10)
        sh = QHBoxLayout()
        s_lbl = QLabel("Host Environment & Forensic Engine Readiness")
        s_lbl.setObjectName("SectionHeader")
        btn_tools = QPushButton("Manage Tools in Settings")
        btn_tools.clicked.connect(lambda: self.navigate_cb("settings"))
        sh.addWidget(s_lbl, 1)
        sh.addWidget(btn_tools)
        sl.addLayout(sh)
        self.lbl_env = QLabel()
        self.lbl_env.setWordWrap(True)
        self.lbl_env.setObjectName("PageSubtitle")
        sl.addWidget(self.lbl_env)
        layout.addWidget(sys_card)
        layout.addStretch()

    def refresh(self) -> None:
        case_id = self.ctx.current_case_id or None
        m = self.ctx.db.get_dashboard_metrics(case_id) if case_id else {}
        all_findings = self.ctx.db.list_findings(case_id) if case_id else []
        self._all_findings = all_findings
        sev_counts = Counter((finding["severity"] or "Info").strip().capitalize() for finding in all_findings)
        critical = sev_counts.get("Critical", 0)
        hi = sev_counts.get("High", 0)
        med = sev_counts.get("Medium", 0)

        self.card_cases.set_value("Active" if case_id else "Inactive", case_id or "No active workspace")
        self.card_alerts.set_value(str(critical + hi + med), f"{critical} Critical | {hi} High | {med} Medium")
        self.card_findings.set_value(str(len(all_findings)))
        self.card_timeline.set_value(str(m.get("timeline_count", 0)))
        self.card_tasks.set_value(f"{m.get('completed_tasks', 0)} / {m.get('pending_tasks', 0)}")

        active_modules = {report_module(module) for module in m.get("data_modules", []) if module}
        self.card_modules.set_value(str(len(active_modules)))

        avail = sum(1 for t in self.ctx.tool_statuses if t.status == ToolAvailability.AVAILABLE.value)
        total_t = len(self.ctx.tool_statuses)
        self.card_tools.set_value(f"{avail} / {total_t}")

        ok, count, audit_message = self.ctx.db.verify_audit_chain()
        audit_detail = f"{count} entries across all workspaces" if ok else audit_message
        self.card_audit.set_value("Verified" if ok else "ALERT", audit_detail)

        self._populate_findings()

        tl_rows = self.ctx.db.query_timeline(case_id, limit=25, newest_first=True) if case_id else []
        self.lbl_timeline_empty.setVisible(not tl_rows)
        self.tbl_timeline.populate([
            [format_timeline_utc(r["timestamp_utc"])[:19], r["source_module"], r["category"], r["summary"][:100]]
            for r in tl_rows
        ])

        module_counts = Counter(report_module(finding["module"]) for finding in all_findings)
        self.chart_modules.setMinimumHeight(max(170, 46 + 18 * len(module_counts)))
        self.chart_modules.set_data(module_counts, max_bars=len(module_counts))
        self.chart_severity.set_data(dict(sev_counts))

        env = self.ctx.system_info
        missing = [t.binary for t in self.ctx.tool_statuses if t.status == ToolAvailability.UNAVAILABLE.value]
        needs_check = [t.binary for t in self.ctx.tool_statuses if t.status == ToolAvailability.PARTIAL.value]
        self.lbl_env.setText(
            f"OS: {env.get('os')} ({env.get('distro')}) | Kernel: {env.get('os_release')} | "
            f"Arch: {env.get('architecture')} | Python: {env.get('python_version')} | "
            f"Disk: {env.get('disk_free_gb')}\n"
            f"Optional External Binaries Not Found on Current Host ({len(missing)}): "
            f"{', '.join(missing) or 'None'}\n"
            f"Detected tools that failed their basic check ({len(needs_check)}): {', '.join(needs_check) or 'None'}"
        )

    def _populate_findings(self) -> None:
        findings = getattr(self, "_all_findings", [])
        sev_f = self.cmb_sev.currentText() if hasattr(self, "cmb_sev") else "All Severities"
        if sev_f != "All Severities":
            findings = [f for f in findings if (f.get("severity") or "Info").strip().casefold() == sev_f.casefold()]
        self.tbl_findings.populate([
            [r["module"], r["category"], r["title"], r["severity"], r["created_at"][:19]]
            for r in findings[:40]
        ])

    def _on_finding_double_click(self, row: int, _col: int) -> None:
        mod_item = self.tbl_findings.item(row, 0)
        if not mod_item:
            return
        mod = mod_item.text()
        route_map = {
            "system_triage": "system_overview",
            "configuration_persistence": "system_overview",
        }
        self.navigate_cb(route_map.get(mod, mod))

    def _import_bundle(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(self, "Open Portable Forensic Bundle (.zip)", "", "ZIP (*.zip)")
        if not path_str:
            return
        try:
            try:
                res = import_forensic_bundle_zip(self.ctx, Path(path_str))
            except BundleMergeRequired:
                choice = QMessageBox.question(
                    self, "Merge Bundle Into Workspace?",
                    "This workspace already contains investigation data. Merge the bundle into it?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if choice != QMessageBox.StandardButton.Yes:
                    return
                res = import_forensic_bundle_zip(self.ctx, Path(path_str), allow_merge=True)
            if res["already_imported"]:
                QMessageBox.information(self, "Bundle Already Imported", "This bundle is already saved in the current workspace.")
                return
            self.refresh()
            QMessageBox.information(
                self,
                "Bundle Loaded",
                f"Restored {res['imported_findings']} findings, {res['imported_timeline']} timeline events.\n"
                f"Modules: {', '.join(res['modules']) or 'DB'}",
            )
        except Exception as exc:
            QMessageBox.critical(self, "Bundle Import Failed", f"Could not import bundle:\n{exc}")

    def _run_full_system_triage(self) -> None:
        case_id = self.ctx.current_case_id or "LFS-WORKSPACE"
        root = Path("/") if Path("/etc/passwd").is_file() else Path.home()
        include_protected = self.chk_protected_cron.isChecked() and root == Path("/")

        def _work(progress_cb, is_cancelled):
            scan_warnings: dict[str, list[str]] = {}

            def collect(key, label, read, default):
                try:
                    return read()
                except (PermissionError, FileNotFoundError, NotADirectoryError) as error:
                    scan_warnings.setdefault(key, []).append(f"{label}: {error}")
                    return default

            progress_cb(10, "Collecting OS, hardware, apps, drivers & Trash...")
            sys_ov = {
                "system_info": collect("system_overview", "System information", collect_full_system_info, {}),
                "apps": collect("system_overview", "Installed software", collect_installed_software, []),
                "processes": collect("system_overview", "Processes", collect_running_processes, []),
                "drivers": collect("system_overview", "Kernel drivers", collect_kernel_drivers, []),
                "network_state": collect("system_overview", "Network state", collect_live_network_state, []),
                "trash": collect("system_overview", "Trash", collect_trash_files, []),
            }
            progress_cb(30, "Scanning user media & documents...")
            media = collect("media", "Media", lambda: collect_user_media(max_files=500), [])

            progress_cb(45, "Analyzing Linux user activity & wtmp/lastlog...")
            ua = collect("user_activity", "User activity", lambda: analyze_user_activity(root), {"users": []})

            progress_cb(60, "Scanning persistence & services...")

            def request_protected_cron():
                progress_cb(60, "Waiting for Linux authorization to read protected cron files...")
                return read_protected_crontabs()

            def scan_persistence():
                if include_protected:
                    return analyze_linux_configuration(root, protected_cron_reader=request_protected_cron)
                return analyze_linux_configuration(root)

            pers = collect("persistence", "Persistence", scan_persistence, {})

            progress_cb(75, "Parsing logs & USB devices...")
            logs_res = collect("logs", "System logs", lambda: analyze_linux_logs(Path("/var/log")), {"events": []})
            if not any(event.get("timestamp_utc") for event in logs_res["events"]):
                logs_res["events"].extend(collect("logs", "Systemd journal", lambda: query_systemd_journal(limit=200), []))
                logs_res["total_events"] = len(logs_res["events"])
            usb = collect("usb", "USB logs", lambda: parse_usb_artifacts(Path("/var/log")), [])
            usb += collect("usb", "Live USB devices", detect_live_usb_devices, [])

            progress_cb(82, "Inspecting live network sockets & malware staging...")
            net_deep = collect("network", "Network artifacts", lambda: analyze_linux_network_deep(root), {})
            staging = collect("malware_staging", "Malware staging", lambda: scan_malware_and_rootkit_indicators(root), [])

            progress_cb(92, "Discovering & analyzing all browser profiles...")
            profiles: list[dict[str, str]] = []
            seen_prof: set[str] = set()
            for base in (Path("/home"), Path("/root"), Path.home()):
                detected = collect("browser", f"Browser profiles in {base}", lambda: discover_browser_profiles(base), [])
                for p in detected:
                    if p["path"] not in seen_prof:
                        seen_prof.add(p["path"])
                        profiles.append(p)
            scanned_profiles = profiles[:6]
            browser_data: dict = {
                "history": [], "downloads": [], "cookies": [], "bookmarks": [],
                "extensions": [], "search_queries": [], "top_domains": [], "integrity": [], "warnings": [],
            }
            for p in scanned_profiles:
                b = collect(
                    "browser", f"Browser profile {p['path']}",
                    lambda: analyze_browser_profile(Path(p["path"]), p["browser"]), {},
                )
                for k in browser_data:
                    rows = b.get(k, [])
                    if k == "history":
                        rows = [{**row, "profile_path": p["path"]} for row in rows]
                    browser_data[k].extend(rows)
            browser_data["scanned_profiles"] = scanned_profiles
            browser_data["discovered_profile_count"] = len(profiles)

            results = {
                "system_overview": sys_ov,
                "media": media,
                "user_activity": ua,
                "persistence": pers,
                "logs": logs_res,
                "usb": usb,
                "network": net_deep,
                "malware_staging": staging,
                "browser": browser_data,
            }
            record_triage_results(self.ctx.db, case_id, results, "Dashboard Auto-Triage", scan_warnings=scan_warnings)
            warning_messages = [warning for messages in scan_warnings.values() for warning in messages]
            for result in results.values():
                if isinstance(result, dict) and isinstance(result.get("warnings"), list):
                    warning_messages.extend(str(warning) for warning in result["warnings"])
            return results, list(dict.fromkeys(warning_messages))

        def _done(result: tuple[dict, list[str]]) -> None:
            res, warnings = result
            self.ctx.triage_cache.update(res)
            tl = user_activity_timeline_events(case_id, res["user_activity"])
            for e in res["persistence"].get("entries", []):
                if e["risk"] in ("High", "Medium"):
                    self.ctx.db.add_finding(
                        FindingModel(
                            case_id=case_id,
                            module="configuration_persistence",
                            category=e["category"],
                            title=e["name"],
                            description=e["summary"],
                            severity=e["risk"],
                            source_ref=e["source_path"],
                            timestamp=e["mtime_utc"],
                        )
                    )
            for visit in res["browser"].get("history", []):
                timestamp = format_timeline_utc(visit.get("visit_time_utc") or "")
                if timestamp:
                    tl.append(TimelineEventModel(
                        case_id=case_id, source_module="browser", category="Web Visit", timestamp_utc=timestamp,
                        source_ref=visit.get("profile_path", ""), summary=f"{visit['browser']}: {visit['url']}",
                    ))
            log_events = sorted(
                (event for event in res["logs"].get("events", []) if event.get("timestamp_utc") or event.get("raw_ts")),
                key=lambda event: event.get("timestamp_utc") or "",
                reverse=True,
            )
            for ev in log_events[:200]:
                if ev.get("timestamp_utc") or ev.get("raw_ts"):
                    tl.append(
                        TimelineEventModel(
                            case_id=case_id,
                            timestamp_utc=ev.get("timestamp_utc") or "",
                            original_timestamp=ev.get("raw_ts") or "",
                            timezone_info="UTC" if ev.get("timestamp_utc") else "Unresolved",
                            source_module="logs",
                            category=ev["category"],
                            summary=f"[{ev['process']}] {ev['message'][:120]}",
                            source_ref=ev["source"],
                            severity=ev["severity"],
                        )
                    )
            for s in res.get("network", {}).get("suspicious", [])[:20]:
                self.ctx.db.add_finding(
                    FindingModel(
                        case_id=case_id,
                        module="network",
                        category="Live Network Indicator",
                        title=s["reason"],
                        description=f"{s['src']} -> {s['dst']}",
                        severity="Medium",
                        source_ref=str(root),
                    )
                )
            for st_hit in res.get("malware_staging", [])[:20]:
                self.ctx.db.add_finding(
                    FindingModel(
                        case_id=case_id,
                        module="malware",
                        category="Staging Anomaly",
                        title=f"{st_hit['name']}: {st_hit['reason']}",
                        description=st_hit["path"],
                        severity="Medium",
                        source_ref=st_hit["path"],
                    )
                )
            self.ctx.db.add_timeline_events(tl, deduplicate=True)
            self.ctx.notify_data_updated("full_triage")
            self.refresh()
            warning_text = ""
            if warnings:
                warning_text = "\n\nSkipped sources and scan limits\n" + "\n".join(warnings[:8])
                if len(warnings) > 8:
                    warning_text += f"\nSee the report for all {len(warnings)} warnings."
            protected_count = res["persistence"].get("protected_crontabs_read", 0)
            protected_text = f"\n- Protected cron files read: {protected_count}" if protected_count else ""
            QMessageBox.information(
                self,
                "Full System Triage Complete with Warnings" if warnings else "Full System Triage Complete",
                f"Collected:\n"
                f"- Apps: {len(res['system_overview']['apps'])} | Drivers: {len(res['system_overview']['drivers'])}\n"
                f"- Processes: {len(res['system_overview']['processes'])} | Trash: {len(res['system_overview']['trash'])}\n"
                f"- Media: {len(res['media'])} | Users: {len(res['user_activity']['users'])}\n"
                f"- Logs: {len(res['logs']['events'])} | USB: {len(res['usb'])}\n"
                f"- Live Sockets: {len(res.get('network', {}).get('conversations', []))} | Staging Hits: {len(res.get('malware_staging', []))}"
                f"{protected_text}{warning_text}",
            )

        self.ctx.task_manager.submit(
            "full_triage",
            "One-Click Full Linux System Triage",
            _work,
            case_id=case_id,
            on_finished=_done,
            on_failed=lambda err: QMessageBox.warning(self, "Full System Triage Error", err),
        )
