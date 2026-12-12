"""Module 07: Linux Network Forensics — GUI Page."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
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
from app.models.forensic_models import FindingModel, Severity, TimelineEventModel
from app.workers.task_manager import TaskCancelledError
from modules.network.live_capture import CaptureAuthorizationCancelled, capture_live_packets
from modules.network.network_service import analyze_linux_network_deep, analyze_pcap
from ui.components.common_widgets import BarChartWidget, CardFrame, ForensicTable, PageHeader, export_multi_section_report


class NetworkPage(QWidget):
    """PCAP/PCAPNG packet, DNS, HTTP, endpoint, and Linux firewall/NetworkManager analyzer."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._packet_warnings: list[str] = []
        self._packet_source = ""
        self._summary_source = ""
        self._config_source = ""
        self.ctx = ctx
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(
            PageHeader(
                "Network Analysis",
                "Inspect PCAP/PCAPNG captures (DNS, HTTP, endpoints, protocols) and Linux UFW / NetworkManager artifacts.",
                badge_text="Scapy Engine Ready",
                badge_type="success",
            )
        )

        ctrl = CardFrame()
        cl = QVBoxLayout(ctrl)
        cl.setContentsMargins(14, 10, 14, 10)

        r1 = QHBoxLayout()
        self.ed_pcap = QLineEdit()
        self.ed_pcap.setPlaceholderText("Select PCAP / PCAPNG file...")
        btn_b = QPushButton("Browse PCAP...")
        btn_b.clicked.connect(self._browse_pcap)
        btn_run = QPushButton("Analyze PCAP")
        btn_run.setObjectName("PrimaryButton")
        btn_run.clicked.connect(self._run_pcap)
        btn_exp = QPushButton("Export Report (PDF / HTML / CSV / JSON)")
        btn_exp.clicked.connect(self._export_packets)
        r1.addWidget(QLabel("PCAP File:"))
        r1.addWidget(self.ed_pcap, 1)
        r1.addWidget(btn_b)
        r1.addWidget(btn_run)
        r1.addWidget(btn_exp)
        cl.addLayout(r1)

        r2 = QHBoxLayout()
        self.ed_root = QLineEdit()
        self.ed_root.setPlaceholderText("Linux root for UFW / resolv.conf / NetworkManager / live sockets...")
        btn_r = QPushButton("Browse Root...")
        btn_r.clicked.connect(self._browse_root)
        btn_auto = QPushButton("Auto-Detect System (/)")
        btn_auto.setObjectName("AutoButton")
        btn_auto.clicked.connect(self._auto_detect_cfg)
        btn_cfg = QPushButton("Inspect Network Config/Logs")
        btn_cfg.clicked.connect(self._run_cfg)
        self.btn_live = QPushButton("Live Capture (10s)")
        self.btn_live.clicked.connect(self._run_live_capture)
        r2.addWidget(QLabel("Linux Root:"))
        r2.addWidget(self.ed_root, 1)
        r2.addWidget(btn_r)
        r2.addWidget(btn_auto)
        r2.addWidget(btn_cfg)
        r2.addWidget(self.btn_live)
        cl.addLayout(r2)

        r3 = QHBoxLayout()
        self.ed_filter = QLineEdit()
        self.ed_filter.setPlaceholderText("Filter tables by IP, domain, port, protocol, or keyword...")
        self.ed_filter.textChanged.connect(self._apply_filter)
        r3.addWidget(QLabel("Filter:"))
        r3.addWidget(self.ed_filter, 1)
        cl.addLayout(r3)
        layout.addWidget(ctrl)

        self.tabs = QTabWidget()
        self.tbl_pkts = ForensicTable(["No", "Timestamp (UTC)", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Length", "Src MAC", "Dst MAC"])
        self.tbl_conv = ForensicTable(["Protocol", "Source", "Destination", "Packets", "Bytes", "First Seen", "Last Seen"])
        self.tbl_dns = ForensicTable(["Timestamp (UTC)", "Source IP", "DNS Query", "Type"])
        self.tbl_http = ForensicTable(["Timestamp (UTC)", "Source IP", "Dest IP", "Host", "HTTP Line"])
        self.tbl_tls = ForensicTable(["Timestamp (UTC)", "Source IP", "Dest IP", "Dest Port", "TLS SNI Hostname"])
        self.tbl_endpoints = ForensicTable(["Endpoint IP", "Packet Count"])
        self.tbl_susp = ForensicTable(["Timestamp (UTC)", "Source", "Destination", "Indicator"])
        self.tbl_cfg = ForensicTable(["Type", "Source", "Timestamp", "Summary"])

        self.proto_chart = BarChartWidget("Protocol Distribution")

        self.tabs.addTab(self.tbl_pkts, "Packets")
        self.tabs.addTab(self.tbl_conv, "Conversations")
        self.tabs.addTab(self.tbl_dns, "DNS Queries")
        self.tabs.addTab(self.tbl_http, "HTTP Metadata")
        self.tabs.addTab(self.tbl_tls, "TLS SNI")
        self.tabs.addTab(self.tbl_endpoints, "Endpoints")
        self.tabs.addTab(self.proto_chart, "Protocol Chart")
        self.tabs.addTab(self.tbl_susp, "Suspicious Activity")
        self.tabs.addTab(self.tbl_cfg, "Network Config & UFW")
        layout.addWidget(self.tabs, 1)

    def _browse_pcap(self) -> None:
        p, _ = QFileDialog.getOpenFileName(self, "Select PCAP/PCAPNG", "", "Captures (*.pcap *.pcapng *.cap);;All (*)")
        if p:
            self.ed_pcap.setText(p)

    def _browse_root(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Select Linux Root")
        if d:
            self.ed_root.setText(d)

    def _run_pcap(self) -> None:
        pcap = Path(self.ed_pcap.text().strip())
        if not pcap.is_file():
            QMessageBox.warning(self, "Invalid PCAP", "Select a valid PCAP or PCAPNG file.")
            return
        case_id = self.ctx.current_case_id

        def _work(progress_cb, is_cancelled):
            progress_cb(30, f"Dissecting {pcap.name}...")
            return analyze_pcap(pcap)

        def _done(res: dict) -> None:
            if res.get("error"):
                QMessageBox.critical(self, "PCAP Error", res["error"])
                return
            self._packet_warnings = res.get("warnings", [])
            self._packet_source = self._summary_source = str(pcap)
            self.tbl_pkts.populate([
                [p["no"], p["timestamp_utc"][:19], p["src_ip"], p["sport"], p["dst_ip"], p["dport"], p["proto"], p["length"], p["src_mac"], p["dst_mac"]]
                for p in res["packets"]
            ])
            self.tbl_conv.populate([
                [c["protocol"], c["src"], c["dst"], c["packets"], c["bytes"], c["first_seen"][:19], c["last_seen"][:19]]
                for c in res.get("conversations", [])
            ])
            self.tbl_dns.populate([[d["timestamp_utc"][:19], d["src_ip"], d["query"], d["qtype"]] for d in res["dns"]])
            self.tbl_http.populate([[h["timestamp_utc"][:19], h["src_ip"], h["dst_ip"], h["host"], h["request_line"]] for h in res["http"]])
            self.tbl_tls.populate([[t["timestamp_utc"][:19], t["src_ip"], t["dst_ip"], t["dport"], t["sni"]] for t in res.get("tls", [])])
            self.tbl_endpoints.populate([[e["ip"], e["packet_count"]] for e in res["endpoints"]])
            self.proto_chart.set_data(res.get("protocols", {}))
            self.tbl_susp.populate([[s["timestamp_utc"][:19], s["src"], s["dst"], s["reason"]] for s in res["suspicious"]])

            if case_id:
                self.ctx.db.record_analysis_result(
                    case_id,
                    "network",
                    f"Analyzed {pcap.name}: {res['total_packets']} packets, {len(res['dns'])} DNS, {len(res['http'])} HTTP",
                    {"capture": str(pcap), **res},
                    warnings=self._packet_warnings,
                    status="Partial" if res.get("truncated") else "Completed",
                )
                for s in res["suspicious"][:20]:
                    self.ctx.db.add_finding(
                        FindingModel(
                            case_id=case_id,
                            module="network",
                            category="Suspicious Port",
                            title=s["reason"],
                            description=f"{s['src']} -> {s['dst']}",
                            severity=Severity.MEDIUM.value,
                            source_ref=str(pcap),
                            timestamp=s["timestamp_utc"],
                        )
                    )
                tl = [
                    TimelineEventModel(
                        case_id=case_id,
                        timestamp_utc=d["timestamp_utc"],
                        source_module="network",
                        category="DNS Query",
                        summary=f"DNS {d['src_ip']} -> {d['query']}",
                        source_ref=str(pcap),
                    )
                    for d in res["dns"][:200]
                ]
                self.ctx.db.add_timeline_events(tl)
                self.ctx.notify_data_updated("network")
            if self._packet_warnings:
                self.ctx.status_message.emit(self._packet_warnings[0])
                QMessageBox.information(self, "Partial PCAP Analysis", "\n".join(self._packet_warnings))

        self.ctx.task_manager.submit("network", f"Analyze PCAP {pcap.name}", _work, case_id=case_id, on_finished=_done)

    def _auto_detect_cfg(self) -> None:
        target = Path("/") if Path("/etc").is_dir() else Path.home()
        self.ed_root.setText(str(target))
        self._run_cfg()

    def _run_cfg(self) -> None:
        raw = self.ed_root.text().strip()
        if not raw:
            QMessageBox.warning(self, "Missing Path", "Select a Linux root directory or click 'Auto-Detect System (/)'.")
            return
        root = Path(raw)
        if not root.is_dir():
            QMessageBox.warning(self, "Invalid Root", f"Directory not found: {root}")
            return
        case_id = self.ctx.current_case_id

        def _work(progress_cb, is_cancelled):
            progress_cb(30, f"Deep scanning network artifacts & sockets in {root}...")
            return analyze_linux_network_deep(root)

        def _done(res: dict) -> None:
            self._config_source = self._summary_source = str(root)
            self.tbl_cfg.populate([[r["type"], r["source"], r["timestamp"], r["summary"]] for r in res["artifacts"]])
            self.tbl_conv.populate([
                [c["protocol"], c["src"], c["dst"], c["packets"], c["bytes"], c["first_seen"], c["last_seen"]]
                for c in res.get("conversations", [])
            ])
            self.tbl_dns.populate([[d["timestamp_utc"], d["src_ip"], d["query"], d["qtype"]] for d in res.get("dns", [])])
            self.tbl_endpoints.populate([[e["ip"], e["packet_count"]] for e in res.get("endpoints", [])])
            self.proto_chart.set_data(res.get("protocols", {}))
            self.tbl_susp.populate([[s["timestamp_utc"], s["src"], s["dst"], s["reason"]] for s in res.get("suspicious", [])])
            self._apply_filter(self.ed_filter.text())
            self.tabs.setCurrentWidget(self.tbl_cfg)

            if case_id:
                self.ctx.db.record_analysis_result(
                    case_id,
                    "network",
                    f"Deep network scan of {root}: {len(res['artifacts'])} artifacts, {len(res['conversations'])} sockets, {len(res['suspicious'])} indicators",
                    {"linux_root": str(root), **res},
                )
                for s in res.get("suspicious", [])[:20]:
                    self.ctx.db.add_finding(
                        FindingModel(
                            case_id=case_id,
                            module="network",
                            category="Live Network Indicator",
                            title=s["reason"],
                            description=f"{s['src']} -> {s['dst']}",
                            severity=Severity.MEDIUM.value,
                            source_ref=str(root),
                        )
                    )
                self.ctx.notify_data_updated("network")

        self.ctx.task_manager.submit("network", f"Deep network scan {root}", _work, case_id=case_id, on_finished=_done)

    def _run_live_capture(self) -> None:
        ans = QMessageBox.question(
            self,
            "Authorize Live Packet Capture",
            "Start a 10-second live packet capture (up to 500 packets) on this system?\n\n"
            "If capture needs administrator permission, Linux will open its authorization dialog.",
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        case_id = self.ctx.current_case_id

        def _work(progress_cb, is_cancelled):
            try:
                return capture_live_packets(self.ctx.config.working_dir, progress_cb)
            except CaptureAuthorizationCancelled as exc:
                raise TaskCancelledError(str(exc)) from exc

        def _done(res: dict) -> None:
            self.btn_live.setEnabled(True)
            self.ed_pcap.setText(res["captured_path"])
            self._packet_source = self._summary_source = res["captured_path"]
            self._packet_warnings = res.get("warnings", [])
            if case_id:
                self.ctx.db.record_analysis_result(case_id, "network", "Live packet capture", res)
                self.ctx.notify_data_updated("network")
            self.tbl_pkts.populate([
                [p["no"], p["timestamp_utc"][:19], p["src_ip"], p["sport"], p["dst_ip"], p["dport"], p["proto"], p["length"], p["src_mac"], p["dst_mac"]]
                for p in res["packets"]
            ])
            self.tbl_conv.populate([
                [c["protocol"], c["src"], c["dst"], c["packets"], c["bytes"], c["first_seen"][:19], c["last_seen"][:19]]
                for c in res.get("conversations", [])
            ])
            self.tbl_dns.populate([[d["timestamp_utc"][:19], d["src_ip"], d["query"], d["qtype"]] for d in res["dns"]])
            self.tbl_http.populate([[h["timestamp_utc"][:19], h["src_ip"], h["dst_ip"], h["host"], h["request_line"]] for h in res["http"]])
            self.tbl_tls.populate([[t["timestamp_utc"][:19], t["src_ip"], t["dst_ip"], t["dport"], t["sni"]] for t in res.get("tls", [])])
            self.tbl_endpoints.populate([[e["ip"], e["packet_count"]] for e in res["endpoints"]])
            self.proto_chart.set_data(res.get("protocols", {}))
            self.tbl_susp.populate([[s["timestamp_utc"][:19], s["src"], s["dst"], s["reason"]] for s in res["suspicious"]])
            self._apply_filter(self.ed_filter.text())
            self.tabs.setCurrentWidget(self.tbl_pkts)

        def _failed(error: str) -> None:
            self.btn_live.setEnabled(True)
            if "cancelled" not in error.lower():
                QMessageBox.warning(self, "Live Capture", error)

        self.ctx.task_manager.submit(
            "network", "Live 10s packet capture", _work, case_id=case_id,
            on_finished=_done, on_failed=_failed,
        )
        self.btn_live.setEnabled(False)

    def _apply_filter(self, text: str) -> None:
        q = text.strip().lower()
        for tbl in (self.tbl_pkts, self.tbl_conv, self.tbl_dns, self.tbl_http, self.tbl_tls, self.tbl_endpoints, self.tbl_susp, self.tbl_cfg):
            for r in range(tbl.rowCount()):
                if not q:
                    tbl.setRowHidden(r, False)
                else:
                    row_txt = " ".join(
                        tbl.item(r, c).text().lower() if tbl.item(r, c) else ""
                        for c in range(tbl.columnCount())
                    )
                    tbl.setRowHidden(r, q not in row_txt)

    def _export_packets(self) -> None:
        kpis = [
            ("Packets", self.tbl_pkts.rowCount()),
            ("Conversations", self.tbl_conv.rowCount()),
            ("DNS Queries", self.tbl_dns.rowCount()),
            ("TLS SNI", self.tbl_tls.rowCount()),
            ("Suspicious", self.tbl_susp.rowCount()),
        ]
        sections = [
            ("packets", "Packets", self.tbl_pkts),
            ("conversations", "Conversations", self.tbl_conv),
            ("dns", "DNS Queries", self.tbl_dns),
            ("http", "HTTP Metadata", self.tbl_http),
            ("tls", "TLS SNI Hostnames", self.tbl_tls),
            ("endpoints", "Endpoints", self.tbl_endpoints),
            ("suspicious", "Suspicious Activity", self.tbl_susp),
            ("config", "Network Config & UFW", self.tbl_cfg),
        ]
        export_multi_section_report(
            self,
            "Network Forensics Report",
            " | ".join(filter(None, (
                f"Packets, HTTP and TLS: {self._packet_source}" if self._packet_source else "",
                f"Conversations, DNS, endpoints and indicators: {self._summary_source}" if self._summary_source else "",
                f"Configuration: {self._config_source}" if self._config_source else "",
                *self._packet_warnings,
            ))) or "No network analysis has been run.",
            kpis,
            sections,
            "linux_network_forensics_report",
        )
