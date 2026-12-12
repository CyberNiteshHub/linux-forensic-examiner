"""Theme definitions (Midnight Obsidian Dark default + High-Contrast Slate Light theme)."""

from __future__ import annotations

from PySide6.QtGui import QColor, QPalette

from config.app_config import ASSETS_DIR

DARK_THEME = {
    "name": "dark",
    "bg_primary": "#0b0e14",
    "bg_secondary": "#111622",
    "bg_sidebar": "#080f1d",
    "sidebar_text": "#d7e3f6",
    "sidebar_section": "#93b5df",
    "sidebar_hover": "#16263e",
    "sidebar_active": "#2159c7",
    "bg_tertiary": "#1b2333",
    "bg_card": "#151c28",
    "bg_input": "#0d121b",
    "border": "#263147",
    "border_focus": "#3b82f6",
    "checkbox_border": "#93a4ba",
    "text_primary": "#f0f6fc",
    "text_secondary": "#9fb1c6",
    "text_muted": "#6e8199",
    "accent": "#3b82f6",
    "accent_hover": "#2563eb",
    "accent_text": "#ffffff",
    "accent_soft": "rgba(59, 130, 246, 0.16)",
    "success": "#22c55e",
    "warning": "#f59e0b",
    "danger": "#ef4444",
    "info": "#38bdf8",
    "selection": "#1e3a5f",
}

LIGHT_THEME = {
    "name": "light",
    "bg_primary": "#e9eef5",
    "bg_secondary": "#dfe6f0",
    "bg_sidebar": "#081a38",
    "sidebar_text": "#e5efff",
    "sidebar_section": "#9bc7ff",
    "sidebar_hover": "#132c53",
    "sidebar_active": "#1e5ed9",
    "bg_tertiary": "#d0dae6",
    "bg_card": "#ffffff",
    "bg_input": "#ffffff",
    "border": "#b8c4d4",
    "border_focus": "#2563eb",
    "checkbox_border": "#64748b",
    "text_primary": "#0f172a",
    "text_secondary": "#334155",
    "text_muted": "#64748b",
    "accent": "#2563eb",
    "accent_hover": "#1d4ed8",
    "accent_text": "#ffffff",
    "accent_soft": "rgba(37, 99, 235, 0.12)",
    "success": "#15803d",
    "warning": "#b45309",
    "danger": "#b91c1c",
    "info": "#0369a1",
    "selection": "#dbeafe",
}


def build_palette(theme_name: str = "dark") -> QPalette:
    """Build a complete QPalette so Fusion style renders consistent Dark/Light colors on Linux & Windows."""
    t = DARK_THEME if theme_name == "dark" else LIGHT_THEME
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(t["bg_primary"]))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(t["text_primary"]))
    pal.setColor(QPalette.ColorRole.Base, QColor(t["bg_input"]))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor(t["bg_secondary"]))
    pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(t["bg_card"]))
    pal.setColor(QPalette.ColorRole.ToolTipText, QColor(t["text_primary"]))
    pal.setColor(QPalette.ColorRole.Text, QColor(t["text_primary"]))
    pal.setColor(QPalette.ColorRole.Button, QColor(t["bg_tertiary"]))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(t["text_primary"]))
    pal.setColor(QPalette.ColorRole.BrightText, QColor(t["accent"]))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(t["accent"]))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor(t["accent_text"]))
    pal.setColor(QPalette.ColorRole.PlaceholderText, QColor(t["text_muted"]))
    return pal


def build_stylesheet(theme_name: str = "dark") -> str:
    """Generate a cohesive Qt StyleSheet for the chosen theme."""
    t = DARK_THEME if theme_name == "dark" else LIGHT_THEME
    check_icon = (ASSETS_DIR / "checkbox-check.png").as_posix()
    partial_icon = (ASSETS_DIR / "checkbox-partial.png").as_posix()
    return f"""
    QMainWindow, QDialog, QMessageBox {{
        background-color: {t["bg_primary"]};
        color: {t["text_primary"]};
        font-family: "Inter", "Segoe UI", "Ubuntu", "Cantarell", "Noto Sans", sans-serif;
        font-size: 13px;
    }}
    QWidget {{
        color: {t["text_primary"]};
    }}
    QStackedWidget, QScrollArea, QScrollArea > QWidget, QScrollArea > QWidget > QWidget {{
        background-color: {t["bg_primary"]};
        border: none;
    }}
    QFrame#Sidebar, QFrame#Sidebar QScrollArea, QFrame#Sidebar QScrollArea > QWidget, QFrame#Sidebar QScrollArea > QWidget > QWidget {{
        background-color: {t["bg_sidebar"]};
        border: none;
    }}
    QFrame#Sidebar {{
        border-right: 1px solid {t["sidebar_hover"]};
    }}
    QFrame#Sidebar QLabel#SidebarSection {{
        color: {t["sidebar_section"]};
        font-size: 10px;
        font-weight: 700;
        padding: 8px 8px 2px 8px;
    }}
    QFrame#TopBar {{
        background-color: {t["bg_secondary"]};
        border-bottom: 1px solid {t["border"]};
    }}
    QFrame#StatusBarFrame {{
        background-color: {t["bg_secondary"]};
        border-top: 1px solid {t["border"]};
    }}
    QFrame#Card {{
        background-color: {t["bg_card"]};
        border: 1px solid {t["border"]};
        border-radius: 8px;
    }}
    QLabel {{
        background-color: transparent;
        color: {t["text_primary"]};
    }}
    QLabel#PageTitle {{
        font-size: 20px;
        font-weight: 700;
        color: {t["text_primary"]};
    }}
    QLabel#PageSubtitle {{
        font-size: 12px;
        color: {t["text_secondary"]};
    }}
    QLabel#SectionHeader {{
        font-size: 14px;
        font-weight: 600;
        color: {t["text_primary"]};
    }}
    QLabel#MetricValue {{
        font-size: 24px;
        font-weight: 700;
        color: {t["accent"]};
    }}
    QLabel#MetricLabel {{
        font-size: 12px;
        color: {t["text_secondary"]};
    }}
    QLabel#BadgeSuccess {{
        background-color: rgba(34, 197, 94, 0.14);
        color: {t["success"]};
        border: 1px solid {t["success"]};
        border-radius: 4px;
        padding: 3px 10px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#BadgeWarning {{
        background-color: rgba(245, 158, 11, 0.14);
        color: {t["warning"]};
        border: 1px solid {t["warning"]};
        border-radius: 4px;
        padding: 3px 10px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#BadgeDanger {{
        background-color: rgba(239, 68, 68, 0.14);
        color: {t["danger"]};
        border: 1px solid {t["danger"]};
        border-radius: 4px;
        padding: 3px 10px;
        font-size: 11px;
        font-weight: 600;
    }}
    QPushButton {{
        background-color: {t["bg_tertiary"]};
        color: {t["text_primary"]};
        border: 1px solid {t["border"]};
        border-radius: 6px;
        padding: 6px 14px;
        font-weight: 500;
    }}
    QPushButton:hover {{
        border-color: {t["accent"]};
        background-color: {t["accent_soft"]};
    }}
    QPushButton:pressed {{
        background-color: {t["selection"]};
    }}
    QPushButton:disabled {{
        color: {t["text_muted"]};
        background-color: {t["bg_input"]};
    }}
    QPushButton#PrimaryButton {{
        background-color: {t["accent"]};
        color: {t["accent_text"]};
        border: 1px solid {t["accent"]};
        font-weight: 600;
    }}
    QPushButton#PrimaryButton:hover {{
        background-color: {t["accent_hover"]};
        border-color: {t["accent_hover"]};
    }}
    QPushButton#AutoButton {{
        background-color: #4f46e5;
        color: #ffffff;
        border: 1px solid #6366f1;
        font-weight: 600;
    }}
    QPushButton#AutoButton:hover {{
        background-color: #4338ca;
        border-color: #818cf8;
    }}
    QPushButton#AutoButton:pressed {{
        background-color: #3730a3;
    }}
    QPushButton#DangerButton {{
        background-color: rgba(239, 68, 68, 0.14);
        color: {t["danger"]};
        border: 1px solid {t["danger"]};
    }}
    QFrame#Sidebar QPushButton#NavButton {{
        text-align: left;
        padding: 8px 12px;
        border: none;
        border-radius: 6px;
        background-color: transparent;
        color: {t["sidebar_text"]};
        font-weight: 500;
    }}
    QFrame#Sidebar QPushButton#NavButton:hover {{
        background-color: {t["sidebar_hover"]};
    }}
    QFrame#Sidebar QPushButton#NavButton[active="true"] {{
        background-color: {t["sidebar_active"]};
        color: {t["accent_text"]};
        border: none;
        border-radius: 6px;
        font-weight: 600;
    }}
    QLineEdit, QTextEdit, QPlainTextEdit, QTextBrowser, QComboBox, QSpinBox, QDateTimeEdit {{
        background-color: {t["bg_input"]};
        color: {t["text_primary"]};
        border: 1px solid {t["border"]};
        border-radius: 6px;
        padding: 6px 10px;
        selection-background-color: {t["accent"]};
        selection-color: {t["accent_text"]};
    }}
    QComboBox QAbstractItemView {{
        background-color: {t["bg_card"]};
        color: {t["text_primary"]};
        border: 1px solid {t["border"]};
        selection-background-color: {t["selection"]};
        selection-color: {t["text_primary"]};
    }}
    QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus {{
        border-color: {t["border_focus"]};
    }}
    QCheckBox {{
        background-color: transparent;
        color: {t["text_primary"]};
        spacing: 8px;
        min-height: 26px;
    }}
    QCheckBox:disabled {{
        color: {t["text_muted"]};
    }}
    QCheckBox::indicator {{
        width: 18px;
        height: 18px;
        background-color: {t["bg_input"]};
        border: 1px solid {t["checkbox_border"]};
        border-radius: 4px;
    }}
    QCheckBox::indicator:unchecked:hover, QCheckBox::indicator:unchecked:focus {{
        background-color: {t["accent_soft"]};
        border-color: {t["border_focus"]};
    }}
    QCheckBox::indicator:checked, QCheckBox::indicator:indeterminate {{
        background-color: #2563eb;
        border-color: #2563eb;
    }}
    QCheckBox::indicator:checked:hover, QCheckBox::indicator:indeterminate:hover {{
        background-color: #1d4ed8;
    }}
    QCheckBox::indicator:checked {{
        image: url("{check_icon}");
    }}
    QCheckBox::indicator:indeterminate {{
        image: url("{partial_icon}");
    }}
    QCheckBox::indicator:disabled {{
        background-color: {t["bg_tertiary"]};
        border-color: {t["border"]};
    }}
    QCheckBox::indicator:checked:disabled, QCheckBox::indicator:indeterminate:disabled {{
        background-color: {t["text_muted"]};
    }}
    QTableWidget, QTreeWidget, QListWidget {{
        background-color: {t["bg_card"]};
        alternate-background-color: {t["bg_primary"]};
        color: {t["text_primary"]};
        border: 1px solid {t["border"]};
        border-radius: 6px;
        gridline-color: {t["border"]};
        selection-background-color: {t["selection"]};
        selection-color: {t["text_primary"]};
    }}
    QHeaderView::section {{
        background-color: {t["bg_tertiary"]};
        color: {t["text_primary"]};
        border: none;
        border-right: 1px solid {t["border"]};
        border-bottom: 1px solid {t["border"]};
        padding: 6px 10px;
        font-weight: 600;
    }}
    QTableCornerButton::section {{
        background-color: {t["bg_tertiary"]};
        border: none;
    }}
    QTabWidget::pane {{
        border: 1px solid {t["border"]};
        border-radius: 6px;
        background-color: {t["bg_card"]};
        top: -1px;
    }}
    QTabBar::tab {{
        background-color: {t["bg_secondary"]};
        color: {t["text_secondary"]};
        border: 1px solid {t["border"]};
        border-bottom: none;
        padding: 7px 14px;
        margin-right: 2px;
        border-top-left-radius: 6px;
        border-top-right-radius: 6px;
    }}
    QTabBar::tab:selected {{
        background-color: {t["bg_card"]};
        color: {t["accent"]};
        font-weight: 600;
    }}
    QProgressBar {{
        background-color: {t["bg_input"]};
        border: 1px solid {t["border"]};
        border-radius: 4px;
        text-align: center;
        color: {t["text_primary"]};
        height: 14px;
    }}
    QProgressBar::chunk {{
        background-color: {t["accent"]};
        border-radius: 3px;
    }}
    QScrollBar:vertical {{
        background: {t["bg_primary"]};
        width: 10px;
        margin: 0px;
    }}
    QScrollBar::handle:vertical {{
        background: {t["border"]};
        min-height: 24px;
        border-radius: 5px;
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    QScrollBar:horizontal {{
        background: {t["bg_primary"]};
        height: 10px;
        margin: 0px;
    }}
    QScrollBar::handle:horizontal {{
        background: {t["border"]};
        min-width: 24px;
        border-radius: 5px;
    }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
        width: 0px;
    }}
    QSplitter::handle {{
        background-color: {t["border"]};
    }}
    QGroupBox {{
        border: 1px solid {t["border"]};
        border-radius: 6px;
        margin-top: 10px;
        padding-top: 10px;
        font-weight: 600;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        left: 10px;
        padding: 0 4px;
        color: {t["text_secondary"]};
    }}
    """
