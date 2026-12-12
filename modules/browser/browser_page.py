"""Module 03: Linux Browser Forensics — GUI Page."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QComboBox,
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
from modules.browser.browser_service import analyze_browser_profile, discover_browser_profiles
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader, export_multi_section_report


class BrowserPage(QWidget):
    """Browser profile discovery and Firefox/Chrome/Chromium/Brave/Opera artifact analyzer."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._data: dict = {}
        self._build_ui()
        self.ctx.data_updated.connect(self._on_external_update)
        self._on_external_update("full_triage")

    def _on_external_update(self, source: str) -> None:
        if source in ("bundle_import", "full_triage") and "browser" in self.ctx.triage_cache:
            res = self.ctx.triage_cache["browser"]
            if isinstance(res, dict) and res:
                self._apply_browser_result(res)

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(
            PageHeader(
                "Browser Activity",
                "Analyze Firefox, Chrome, Chromium, Brave, and Opera profiles (history, downloads, cookies, bookmarks, extensions).",
                badge_text="Credential Safe (No Secrets)",
                badge_type="success",
            )
        )

        ctrl = CardFrame()
        cl = QVBoxLayout(ctrl)
        cl.setContentsMargins(14, 10, 14, 10)

        r1 = QHBoxLayout()
        self.ed_root = QLineEdit()
        self.ed_root.setPlaceholderText("User home directory, /home, or direct browser profile folder...")
        btn_browse = QPushButton("Browse...")
        btn_browse.clicked.connect(self._browse)
        btn_auto = QPushButton("Auto-Detect System Profiles")
        btn_auto.setObjectName("AutoButton")
        btn_auto.clicked.connect(self._auto_detect)
        btn_discover = QPushButton("Discover Profiles")
        btn_discover.clicked.connect(self._discover)
        r1.addWidget(QLabel("Search Path:"))
        r1.addWidget(self.ed_root, 1)
        r1.addWidget(btn_browse)
        r1.addWidget(btn_auto)
        r1.addWidget(btn_discover)
        cl.addLayout(r1)

        r2 = QHBoxLayout()
        self.cmb_profiles = QComboBox()
        btn_analyze = QPushButton("Analyze Selected Profile")
        btn_analyze.clicked.connect(self._analyze)
        btn_analyze_all = QPushButton("Analyze All Browsers")
        btn_analyze_all.setObjectName("PrimaryButton")
        btn_analyze_all.clicked.connect(self._analyze_all)
        btn_export = QPushButton("Export Report (PDF / HTML / CSV / JSON)")
        btn_export.clicked.connect(self._export)
        r2.addWidget(QLabel("Profile:"))
        r2.addWidget(self.cmb_profiles, 1)
        r2.addWidget(btn_analyze)
        r2.addWidget(btn_analyze_all)
        r2.addWidget(btn_export)
        cl.addLayout(r2)
        layout.addWidget(ctrl)

        fbar = QHBoxLayout()
        self.ed_search = QLineEdit()
        self.ed_search.setPlaceholderText("Filter URL, title, or domain...")
        self.ed_search.textChanged.connect(self._render_history)
        fbar.addWidget(QLabel("URL / Domain Filter:"))
        fbar.addWidget(self.ed_search, 1)
        layout.addLayout(fbar)

        self.tabs = QTabWidget()
        self.tbl_history = ForensicTable(["Browser", "Visit Time (UTC)", "Title", "URL", "Visits", "Indicator"])
        self.tbl_downloads = ForensicTable(["Browser", "Start (UTC)", "Target Path", "URL", "Bytes", "State"])
        self.tbl_cookies = ForensicTable(["Browser", "Host", "Name", "Path", "Secure", "HttpOnly", "Expires (UTC)"])
        self.tbl_bookmarks = ForensicTable(["Browser", "Title", "URL", "Added (UTC)"])
        self.tbl_extensions = ForensicTable(["Browser", "ID", "Name", "Version", "Permissions"])
        self.tbl_searches = ForensicTable(["Browser", "Timestamp (UTC)", "Engine / Site", "Search Query", "URL"])
        self.tbl_domains = ForensicTable(["Domain", "Weighted Visits"])

        self.tabs.addTab(self.tbl_history, "History")
        self.tabs.addTab(self.tbl_searches, "Search Queries")
        self.tabs.addTab(self.tbl_domains, "Top Domains")
        self.tabs.addTab(self.tbl_downloads, "Downloads")
        self.tabs.addTab(self.tbl_cookies, "Cookies (Metadata)")
        self.tabs.addTab(self.tbl_bookmarks, "Bookmarks")
        self.tabs.addTab(self.tbl_extensions, "Extensions")
        layout.addWidget(self.tabs, 1)

    def _browse(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Select Home or Browser Profile Directory")
        if d:
            self.ed_root.setText(d)
            self._discover()

    def _auto_detect(self) -> None:
        """Automatically discover and analyze ALL browser profiles across Firefox, Chrome, Chromium, Brave, Edge, Opera."""
        candidates = [Path("/home"), Path("/root"), Path.home()]
        found: list[dict[str, str]] = []
        seen_paths: set[str] = set()
        for base in candidates:
            if base.is_dir():
                for p in discover_browser_profiles(base):
                    if p["path"] not in seen_paths:
                        seen_paths.add(p["path"])
                        found.append(p)
        self.cmb_profiles.clear()
        for p in found:
            self.cmb_profiles.addItem(f"[{p['browser']}] {p['profile']} — {p['path']}", p)
        if found:
            self.ed_root.setText(f"Auto-detected {len(found)} browser profile(s)")
            self._analyze_profiles(found, f"All {len(found)} Detected Browser Profiles")
        else:
            QMessageBox.information(self, "Auto-Detect", "No local Firefox/Chrome/Chromium/Brave/Edge/Opera profiles found automatically.")

    def _analyze_all(self) -> None:
        profiles = [self.cmb_profiles.itemData(i) for i in range(self.cmb_profiles.count()) if self.cmb_profiles.itemData(i)]
        if not profiles:
            self._auto_detect()
            return
        self._analyze_profiles(profiles, f"All {len(profiles)} Profiles")

    def _discover(self) -> None:
        root = Path(self.ed_root.text().strip())
        if not root.is_dir():
            return
        profs = discover_browser_profiles(root)
        self.cmb_profiles.clear()
        for p in profs:
            self.cmb_profiles.addItem(f"[{p['browser']}] {p['profile']} — {p['path']}", p)
        if not profs:
            QMessageBox.information(self, "No Profiles Found", f"No Firefox or Chromium profiles found under:\n{root}")

    def _analyze(self) -> None:
        prof = self.cmb_profiles.currentData()
        if not prof:
            root = Path(self.ed_root.text().strip())
            if root.is_dir():
                prof = {"browser": "Auto", "profile": root.name, "path": str(root)}
            else:
                QMessageBox.warning(self, "Select Profile", "Discover or select a browser profile directory first.")
                return
        self._analyze_profiles([prof], prof["profile"])

    def _analyze_profiles(self, profiles: list[dict[str, str]], label: str) -> None:
        case_id = self.ctx.current_case_id

        def _work(progress_cb, is_cancelled):
            merged: dict = {
                "profile_path": ", ".join(p["path"] for p in profiles),
                "history": [],
                "downloads": [],
                "cookies": [],
                "bookmarks": [],
                "extensions": [],
                "search_queries": [],
                "top_domains": [],
                "integrity": [],
                "warnings": [],
            }
            total = max(1, len(profiles))
            for idx, p in enumerate(profiles, start=1):
                progress_cb(int((idx / total) * 85), f"Parsing [{p['browser']}] {p['profile']}...")
                res = analyze_browser_profile(Path(p["path"]), p["browser"])
                for k in ("history", "downloads", "cookies", "bookmarks", "extensions", "search_queries", "integrity", "warnings"):
                    merged[k].extend(res.get(k, []))
            from collections import Counter
            dom_counts: Counter[str] = Counter()
            for p_res_dom in profiles:
                pass
            from urllib.parse import urlparse
            for h in merged["history"]:
                netloc = urlparse(h.get("url", "")).netloc.lower()
                if netloc:
                    dom_counts[netloc] += max(1, int(h.get("visit_count", 1) or 1))
            merged["top_domains"] = [{"domain": d, "visits": c} for d, c in dom_counts.most_common(100)]
            merged["history"].sort(key=lambda x: x.get("visit_time_utc", ""), reverse=True)
            return merged

        def _done(res: dict) -> None:
            self.ctx.triage_cache["browser"] = res
            self._apply_browser_result(res)
            if case_id:
                self.ctx.db.record_analysis_result(
                    case_id,
                    "browser",
                    f"Analyzed {label}: {len(res['history'])} history, {len(res['downloads'])} downloads",
                    {key: value for key, value in res.items() if key != "warnings"},
                    warnings=res.get("warnings"),
                )
                tl = []
                for h in res["history"][:300]:
                    if h["suspicious"]:
                        self.ctx.db.add_finding(
                            FindingModel(
                                case_id=case_id,
                                module="browser",
                                category="Suspicious URL",
                                title=h["suspicious"],
                                description=f"Visited {h['url']} ({h['title']})",
                                severity=Severity.MEDIUM.value,
                                source_ref=res["profile_path"][:200],
                                timestamp=h["visit_time_utc"],
                            )
                        )
                    if h["visit_time_utc"]:
                        tl.append(
                            TimelineEventModel(
                                case_id=case_id,
                                timestamp_utc=h["visit_time_utc"],
                                source_module="browser",
                                category="Web Visit",
                                summary=f"{h['browser']}: {h['url']}",
                                source_ref=res["profile_path"][:200],
                            )
                        )
                self.ctx.db.add_timeline_events(tl)
                self.ctx.notify_data_updated("browser")

        self.ctx.task_manager.submit(
            module="browser",
            title=f"Browser analysis ({label})",
            fn=_work,
            case_id=case_id,
            on_finished=_done,
        )

    def _apply_browser_result(self, res: dict) -> None:
        self._data = res
        self._render_history()
        self.tbl_downloads.populate([
            [d["browser"], d["start_utc"][:19], d["target_path"], d["url"], d["bytes"], d["state"]]
            for d in res.get("downloads", [])
        ])
        self.tbl_cookies.populate([
            [c["browser"], c["host"], c["name"], c["path"], c["secure"], c["httponly"], c["expires_utc"][:19]]
            for c in res.get("cookies", [])
        ])
        self.tbl_bookmarks.populate([
            [b["browser"], b["title"], b["url"], b["added_utc"][:19]]
            for b in res.get("bookmarks", [])
        ])
        self.tbl_extensions.populate([
            [e["browser"], e["id"], e["name"], e["version"], e["permissions"]]
            for e in res.get("extensions", [])
        ])
        self.tbl_searches.populate([
            [s["browser"], s["timestamp_utc"][:19], s["engine"], s["query"], s["url"]]
            for s in res.get("search_queries", [])
        ])
        self.tbl_domains.populate([
            [d["domain"], d["visits"]]
            for d in res.get("top_domains", [])
        ])

    def _render_history(self) -> None:
        q = self.ed_search.text().strip().lower()
        rows = []
        for h in self._data.get("history", []):
            if q and q not in (h["url"] + h["title"]).lower():
                continue
            rows.append([
                h["browser"],
                h["visit_time_utc"][:19],
                h["title"],
                h["url"],
                h["visit_count"],
                h["suspicious"],
            ])
        self.tbl_history.populate(rows)

    def _export(self) -> None:
        kpis = [
            ("History Visits", self.tbl_history.rowCount()),
            ("Search Queries", self.tbl_searches.rowCount()),
            ("Top Domains", self.tbl_domains.rowCount()),
            ("Downloads", self.tbl_downloads.rowCount()),
            ("Extensions", self.tbl_extensions.rowCount()),
        ]
        sections = [
            ("history", "Browsing History", self.tbl_history),
            ("searches", "Search Queries", self.tbl_searches),
            ("domains", "Top Visited Domains", self.tbl_domains),
            ("downloads", "Downloads", self.tbl_downloads),
            ("cookies", "Cookies (Metadata)", self.tbl_cookies),
            ("bookmarks", "Bookmarks", self.tbl_bookmarks),
            ("extensions", "Browser Extensions", self.tbl_extensions),
        ]
        export_multi_section_report(
            self,
            "Browser Forensics Report",
            f"Profile: {self.cmb_profiles.currentText() or self.ed_root.text().strip()}",
            kpis,
            sections,
            "linux_browser_forensics_report",
        )
