"""Main Application Window for Linux Forensics Suite."""

from __future__ import annotations

from pathlib import Path
from typing import Callable
from uuid import uuid4

from PySide6.QtCore import QByteArray, QSize, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.app_context import AppContext
from app.models.forensic_models import CaseModel
from config.app_config import APP_NAME, APP_SHORT_NAME, APP_VERSION, BACKGROUND_PATH, LOGO_PATH
from config.theme_config import DARK_THEME, LIGHT_THEME, build_palette, build_stylesheet
from ui.components.common_widgets import ForensicTable


NAV_GROUPS: list[tuple[str, list[tuple[str, str]]]] = [
    (
        "WORKSTATION",
        [
            ("dashboard", "Dashboard"),
            ("system_overview", "System, Apps && Drivers"),
        ],
    ),
    (
        "SYSTEM & LOGS",
        [
            ("logs", "Log Analysis"),
        ],
    ),
    (
        "USER & DEVICES",
        [
            ("user_activity", "User Activity"),
            ("browser", "Browser Activity"),
            ("usb_devices", "USB && External Devices"),
        ],
    ),
    (
        "DEEP ANALYSIS",
        [
            ("memory", "Memory Analysis"),
            ("network", "Network Analysis"),
            ("metadata", "File && Metadata"),
            ("steganography", "Steganography"),
            ("malware", "Malware Investigation"),
        ],
    ),
    (
        "CORRELATION & REPORT",
        [
            ("timeline", "Timeline && Correlation"),
            ("ai_assistant", "AI Assistant"),
            ("reporting", "Report Generator"),
        ],
    ),
    (
        "SYSTEM",
        [
            ("settings", "Settings && Tool Manager"),
            ("help", "Help && About"),
        ],
    ),
]


_NAV_ICON_SVGS: dict[str, str] = {
    "dashboard": '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/>',
    "system_overview": '<rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/>',
    "logs": '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>',
    "user_activity": '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    "browser": '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
    "usb_devices": '<rect x="4" y="4" width="16" height="16" rx="2"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/>',
    "memory": '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/>',
    "network": '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
    "metadata": '<path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/><circle cx="11" cy="15" r="2"/><path d="m14.5 18.5-2-2"/>',
    "steganography": '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
    "malware": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
    "timeline": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    "ai_assistant": '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
    "reporting": '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="18" x2="8" y2="14"/><line x1="12" y1="18" x2="12" y2="12"/><line x1="16" y1="18" x2="16" y2="16"/>',
    "settings": '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
    "help": '<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
}


def _render_svg_icon(svg_body: str, color: str, size: int = 16) -> QIcon:
    """Render a crisp monochrome vector SVG icon into a QIcon."""
    if not svg_body:
        return QIcon()
    try:
        from PySide6.QtSvg import QSvgRenderer
    except ImportError:
        return QIcon()
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" '
        f'viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" '
        f'stroke-linecap="round" stroke-linejoin="round">{svg_body}</svg>'
    )
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pm)
    renderer.render(painter)
    painter.end()
    return QIcon(pm)


def _make_circular_pixmap(path: Path, size: int = 68, border_color: str = "#3b82f6") -> QPixmap | None:
    """Create a crisp circular profile-style avatar QPixmap from an image file."""
    src = QPixmap(str(path))
    if src.isNull():
        return None
    scaled = src.scaled(size, size, Qt.AspectRatioMode.KeepAspectRatioByExpanding, Qt.TransformationMode.SmoothTransformation)
    x_off = max(0, (scaled.width() - size) // 2)
    y_off = max(0, (scaled.height() - size) // 2)
    cropped = scaled.copy(x_off, y_off, size, size)

    out = QPixmap(size, size)
    out.fill(Qt.GlobalColor.transparent)
    painter = QPainter(out)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    path_clip = QPainterPath()
    path_clip.addEllipse(2, 2, size - 4, size - 4)
    painter.setClipPath(path_clip)
    painter.drawPixmap(0, 0, cropped)
    painter.setClipping(False)
    painter.setPen(QPen(QColor(border_color), 2.0))
    painter.drawEllipse(2, 2, size - 4, size - 4)
    painter.end()
    return out


class _WatermarkOverlay(QWidget):
    """Click-through translucent background overlay painted across the workspace."""

    def __init__(self, bg_path: Path, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground, True)
        self._bg_pixmap = QPixmap(str(bg_path)) if bg_path.is_file() else QPixmap()
        self._opacity = 0.05

    def set_theme_opacity(self, theme_name: str) -> None:
        self._opacity = 0.05 if theme_name == "dark" else 0.04
        self.update()

    def paintEvent(self, event) -> None:
        if self._bg_pixmap.isNull():
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        painter.setOpacity(self._opacity)
        scaled = self._bg_pixmap.scaled(
            self.size(),
            Qt.AspectRatioMode.KeepAspectRatioByExpanding,
            Qt.TransformationMode.SmoothTransformation,
        )
        x = (self.width() - scaled.width()) // 2
        y = (self.height() - scaled.height()) // 2
        painter.drawPixmap(x, y, scaled)
        painter.end()


class _WatermarkStackedWidget(QStackedWidget):
    """QStackedWidget with a click-through translucent background watermark overlay."""

    def __init__(self, bg_path: Path, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._overlay = _WatermarkOverlay(bg_path, self)
        self._overlay.setGeometry(self.rect())
        self._overlay.raise_()

    def set_theme_opacity(self, theme_name: str) -> None:
        self._overlay.set_theme_opacity(theme_name)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._overlay.setGeometry(self.rect())
        self._overlay.raise_()

    def addWidget(self, w: QWidget) -> int:
        idx = super().addWidget(w)
        self._overlay.raise_()
        return idx

    def setCurrentIndex(self, index: int) -> None:
        super().setCurrentIndex(index)
        self._overlay.raise_()

    def setCurrentWidget(self, w: QWidget) -> None:
        super().setCurrentWidget(w)
        self._overlay.raise_()


class GlobalSearchDialog(QDialog):
    """Modal dialog displaying global search results across findings and timeline."""

    def __init__(self, query: str, rows: list[dict], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"Global Search: {query}")
        self.resize(860, 440)
        layout = QVBoxLayout(self)
        lbl = QLabel(f"Found {len(rows)} matching records for '{query}'")
        lbl.setObjectName("SectionHeader")
        layout.addWidget(lbl)
        tbl = ForensicTable(["Kind", "Module", "Title / Category", "Details", "Timestamp"])
        tbl.populate([
            [r["kind"], r["module"], r["title"], r["detail"][:140], r["ts"][:19]]
            for r in rows
        ])
        layout.addWidget(tbl)
        btn = QPushButton("Close")
        btn.clicked.connect(self.accept)
        layout.addWidget(btn, 0, Qt.AlignmentFlag.AlignRight)


class MainWindow(QMainWindow):
    """Primary desktop window housing sidebar navigation, top bar, and module workspace."""

    def __init__(self, ctx: AppContext, page_factories: dict[str, Callable[[], QWidget]]) -> None:
        super().__init__()
        self.ctx = ctx
        self.page_factories = page_factories
        self._pages: dict[str, QWidget] = {}
        self._nav_buttons: dict[str, QPushButton] = {}
        self._current_theme = ctx.db.get_setting("theme", ctx.config.theme) or "dark"

        self.setWindowTitle(APP_NAME)
        if LOGO_PATH.is_file():
            self.setWindowIcon(QIcon(str(LOGO_PATH)))
        self.resize(1380, 860)
        self.setMinimumSize(1100, 700)

        self._build_ui()
        self._apply_theme(self._current_theme)
        self._connect_signals()
        self._ensure_default_workspace()
        self.navigate_to("dashboard")

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Top Toolbar
        top_bar = QFrame()
        top_bar.setObjectName("TopBar")
        top_bar.setFixedHeight(54)
        top_layout = QHBoxLayout(top_bar)
        top_layout.setContentsMargins(16, 6, 16, 6)
        top_layout.setSpacing(12)

        brand = QLabel(f"{APP_SHORT_NAME}  |  {APP_NAME}")
        brand.setStyleSheet("font-size: 15px; font-weight: 700; letter-spacing: 0.5px;")
        top_layout.addWidget(brand)

        top_layout.addStretch()

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Global search (findings, timeline, IOCs)...")
        self.search_input.setFixedWidth(280)
        self.search_input.returnPressed.connect(self._run_global_search)
        top_layout.addWidget(self.search_input)

        btn_search = QPushButton("Search")
        btn_search.clicked.connect(self._run_global_search)
        top_layout.addWidget(btn_search)

        self.btn_theme = QPushButton("Light Theme" if self._current_theme == "dark" else "Dark Theme")
        self.btn_theme.clicked.connect(self._toggle_theme)
        top_layout.addWidget(self.btn_theme)

        root_layout.addWidget(top_bar)

        # Middle: Sidebar + Workspace
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(235)
        sb_outer = QVBoxLayout(sidebar)
        sb_outer.setContentsMargins(8, 2, 8, 8)
        sb_outer.setSpacing(2)

        # Left Sidebar Profile-Style Logo Header (large, tight margins, no empty gap)
        if LOGO_PATH.is_file():
            avatar = _make_circular_pixmap(LOGO_PATH, size=160)
            if avatar is not None:
                profile_box = QFrame()
                profile_box.setStyleSheet("background: transparent; border: none;")
                pb_lay = QVBoxLayout(profile_box)
                pb_lay.setContentsMargins(0, 0, 0, 2)
                pb_lay.setSpacing(0)
                pb_lay.setAlignment(Qt.AlignmentFlag.AlignCenter)

                lbl_avatar = QLabel()
                lbl_avatar.setPixmap(avatar)
                lbl_avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
                pb_lay.addWidget(lbl_avatar)

                sb_outer.addWidget(profile_box)

        sb_scroll = QScrollArea()
        sb_scroll.setWidgetResizable(True)
        sb_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        sb_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        sb_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        sb_container = QWidget()
        sb_layout = QVBoxLayout(sb_container)
        sb_layout.setContentsMargins(2, 2, 2, 2)
        sb_layout.setSpacing(2)

        for group_name, items in NAV_GROUPS:
            lbl_grp = QLabel(group_name)
            lbl_grp.setObjectName("SidebarSection")
            sb_layout.addWidget(lbl_grp)
            for key, title in items:
                btn = QPushButton("  " + title)
                btn.setObjectName("NavButton")
                btn.setProperty("active", "false")
                btn.setIconSize(QSize(16, 16))
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.clicked.connect(lambda _=False, k=key: self.navigate_to(k))
                self._nav_buttons[key] = btn
                sb_layout.addWidget(btn)

        sb_layout.addStretch()
        sb_scroll.setWidget(sb_container)
        sb_outer.addWidget(sb_scroll)
        body.addWidget(sidebar)

        self.stack = _WatermarkStackedWidget(BACKGROUND_PATH)
        self.stack.set_theme_opacity(self._current_theme)
        body.addWidget(self.stack, 1)
        root_layout.addLayout(body, 1)

        # Bottom Status Bar
        status_frame = QFrame()
        status_frame.setObjectName("StatusBarFrame")
        status_frame.setFixedHeight(30)
        st_layout = QHBoxLayout(status_frame)
        st_layout.setContentsMargins(14, 2, 14, 2)
        st_layout.setSpacing(12)

        self.lbl_status = QLabel("Ready")
        self.lbl_status.setObjectName("PageSubtitle")
        st_layout.addWidget(self.lbl_status, 1)

        self.task_progress = QProgressBar()
        self.task_progress.setFixedWidth(180)
        self.task_progress.setVisible(False)
        st_layout.addWidget(self.task_progress)

        self.lbl_tasks = QLabel("Tasks: 0 active")
        self.lbl_tasks.setObjectName("PageSubtitle")
        st_layout.addWidget(self.lbl_tasks)

        env = self.ctx.system_info
        self.lbl_sys = QLabel(f"{env.get('os')} | Python {env.get('python_version')}")
        self.lbl_sys.setObjectName("PageSubtitle")
        st_layout.addWidget(self.lbl_sys)

        root_layout.addWidget(status_frame)

    def _connect_signals(self) -> None:
        self.ctx.status_message.connect(self.lbl_status.setText)
        self.ctx.task_manager.task_started.connect(self._on_task_started)
        self.ctx.task_manager.task_progress.connect(self._on_task_progress)
        self.ctx.task_manager.task_completed.connect(self._on_task_done)
        self.ctx.task_manager.task_failed.connect(self._on_task_failed)
        self.ctx.task_manager.active_count_changed.connect(self._on_task_count_changed)

    def _on_task_count_changed(self, count: int) -> None:
        self.lbl_tasks.setText(f"Tasks: {count} active")
        self.ctx.notify_data_updated("task")

    def _on_task_started(self, _tid: str, title: str) -> None:
        self.task_progress.setVisible(True)
        self.task_progress.setValue(0)
        self.lbl_status.setText(f"Running: {title}")

    def _on_task_progress(self, _tid: str, pct: int, msg: str) -> None:
        self.task_progress.setValue(pct)
        if msg:
            self.lbl_status.setText(msg)

    def _on_task_done(self, _tid: str, _res: object) -> None:
        if self.ctx.task_manager.active_count() == 0:
            self.task_progress.setVisible(False)
        self.lbl_status.setText("Background task completed.")

    def _on_task_failed(self, _tid: str, err: str) -> None:
        if self.ctx.task_manager.active_count() == 0:
            self.task_progress.setVisible(False)
        self.lbl_status.setText(f"Task error: {err}")

    def navigate_to(self, key: str) -> None:
        if key not in self.page_factories:
            return
        if key not in self._pages:
            widget = self.page_factories[key]()
            self._pages[key] = widget
            self.stack.addWidget(widget)
        self.stack.setCurrentWidget(self._pages[key])

        for btn_key, btn in self._nav_buttons.items():
            is_active = btn_key == key
            btn.setProperty("active", "true" if is_active else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        self._refresh_nav_icons()

    def _refresh_nav_icons(self) -> None:
        theme = DARK_THEME if self._current_theme == "dark" else LIGHT_THEME
        for btn_key, btn in self._nav_buttons.items():
            is_active = btn.property("active") == "true"
            col = theme["accent_text"] if is_active else theme["sidebar_text"]
            btn.setIcon(_render_svg_icon(_NAV_ICON_SVGS.get(btn_key, ""), col, size=16))

    def _ensure_default_workspace(self) -> None:
        """Start a fresh workspace when the app opens without an active case."""
        if self.ctx.current_case_id:
            return
        workspace = CaseModel(
            case_id=f"LFS-{uuid4().hex}",
            title="Linux Investigation",
        )
        self.ctx.db.create_case(workspace)
        self.ctx.set_current_case(workspace.case_id)
        self.lbl_status.setText("Workspace ready")

    def refresh_case_selector(self) -> None:
        self._ensure_default_workspace()

    def _run_global_search(self) -> None:
        q = self.search_input.text().strip()
        if not q:
            return
        rows = self.ctx.db.global_search(q, self.ctx.current_case_id or None)
        dlg = GlobalSearchDialog(q, rows, self)
        dlg.exec()

    def _toggle_theme(self) -> None:
        new_theme = "light" if self._current_theme == "dark" else "dark"
        self._apply_theme(new_theme)

    def _apply_theme(self, theme_name: str) -> None:
        self._current_theme = theme_name
        app = QApplication.instance()
        if app is not None:
            app.setPalette(build_palette(theme_name))
            app.setStyleSheet(build_stylesheet(theme_name))
        else:
            self.setStyleSheet(build_stylesheet(theme_name))
        self.btn_theme.setText("Light Theme" if theme_name == "dark" else "Dark Theme")
        if hasattr(self, "stack") and isinstance(self.stack, _WatermarkStackedWidget):
            self.stack.set_theme_opacity(theme_name)
        self._refresh_nav_icons()
        self.ctx.db.set_setting("theme", theme_name)
        self.ctx.theme_changed.emit(theme_name)
