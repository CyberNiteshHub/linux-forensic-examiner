"""Entry point for Linux Forensics Suite."""

from __future__ import annotations

import sys
from typing import Callable

from PySide6.QtWidgets import QApplication, QWidget

from app.core.app_context import AppContext
from app.core.logging_config import get_logger, setup_logging
from app.database.db_manager import DatabaseManager
from app.workers.task_manager import BackgroundTaskManager
from config.app_config import APP_NAME, APP_VERSION, get_default_config
from modules.ai_assistant.ai_page import AiAssistantPage
from modules.browser.browser_page import BrowserPage
from modules.logs.logs_page import LogsPage
from modules.malware.malware_page import MalwarePage
from modules.memory.memory_page import MemoryPage
from modules.metadata.metadata_page import MetadataPage
from modules.network.network_page import NetworkPage
from modules.reporting.report_page import ReportPage
from modules.steganography.stego_page import SteganographyPage
from modules.system_triage.system_overview_page import SystemOverviewPage
from modules.timeline.timeline_page import TimelinePage
from modules.usb_devices.usb_page import UsbDevicesPage
from modules.user_activity.user_activity_page import UserActivityPage
from ui.pages.dashboard_page import DashboardPage
from ui.pages.help_page import HelpPage
from ui.pages.settings_page import SettingsPage
from ui.windows.main_window import MainWindow


def build_context() -> AppContext:
    """Initialize configuration, logging, database, and background task manager."""
    config = get_default_config()
    setup_logging(config.logs_dir / "forensics_suite.log")
    logger = get_logger("main")
    logger.info("Starting %s v%s", APP_NAME, APP_VERSION)
    db = DatabaseManager(config.db_path)
    task_mgr = BackgroundTaskManager(db, max_threads=config.max_concurrent_tasks)
    return AppContext(config=config, db=db, task_manager=task_mgr)


def build_main_window(ctx: AppContext) -> MainWindow:
    """Construct MainWindow with lazy-loaded factories for all 18+ sections."""
    win_holder: dict[str, MainWindow] = {}

    def _nav(target: str) -> None:
        if "win" in win_holder:
            win_holder["win"].navigate_to(target)

    page_factories: dict[str, Callable[[], QWidget]] = {
        "dashboard": lambda: DashboardPage(ctx, _nav),
        "system_overview": lambda: SystemOverviewPage(ctx),
        "browser": lambda: BrowserPage(ctx),
        "memory": lambda: MemoryPage(ctx),
        "user_activity": lambda: UserActivityPage(ctx),
        "usb_devices": lambda: UsbDevicesPage(ctx),
        "network": lambda: NetworkPage(ctx),
        "metadata": lambda: MetadataPage(ctx),
        "steganography": lambda: SteganographyPage(ctx),
        "logs": lambda: LogsPage(ctx),
        "malware": lambda: MalwarePage(ctx),
        "timeline": lambda: TimelinePage(ctx),
        "ai_assistant": lambda: AiAssistantPage(ctx),
        "reporting": lambda: ReportPage(ctx),
        "settings": lambda: SettingsPage(ctx),
        "help": lambda: HelpPage(),
    }

    win = MainWindow(ctx, page_factories)
    win_holder["win"] = win
    return win


def main() -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    ctx = build_context()
    win = build_main_window(ctx)
    win.show()
    if "--headless-check" in sys.argv:
        return 0
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
