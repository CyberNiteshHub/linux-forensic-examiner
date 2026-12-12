"""Central Application Context connecting DB, Config, TaskManager, and UI signals."""

from __future__ import annotations

import json

from PySide6.QtCore import QObject, Signal

from app.database.db_manager import DatabaseManager
from app.integrations.tool_manager import detect_external_tools, detect_system_environment
from app.models.forensic_models import ToolStatusModel
from app.workers.task_manager import BackgroundTaskManager
from config.app_config import AppConfig


class AppContext(QObject):
    """Shared state and event bus for the forensic workstation."""

    case_changed = Signal(str)
    data_updated = Signal(str)
    theme_changed = Signal(str)
    status_message = Signal(str)

    def __init__(self, config: AppConfig, db: DatabaseManager, task_manager: BackgroundTaskManager) -> None:
        super().__init__()
        self.config = config
        self.db = db
        self.task_manager = task_manager
        self.current_case_id: str = ""
        self.system_info: dict[str, str] = detect_system_environment()
        self.tool_statuses: list[ToolStatusModel] = detect_external_tools(self.load_custom_tool_paths())
        self.triage_cache: dict[str, object] = {}

    def set_current_case(self, case_id: str) -> None:
        self.current_case_id = case_id
        self.case_changed.emit(case_id)
        if case_id:
            case = self.db.get_case(case_id)
            title = case["title"] if case else case_id
            self.status_message.emit(f"Active Case: {case_id} — {title}")
        else:
            self.status_message.emit("No active case selected")

    def notify_data_updated(self, module_name: str = "") -> None:
        self.data_updated.emit(module_name)

    def load_custom_tool_paths(self) -> dict[str, str]:
        try:
            paths = json.loads(self.db.get_setting("custom_tool_paths", "{}"))
        except json.JSONDecodeError:
            return {}
        if not isinstance(paths, dict):
            return {}
        return {binary: path for binary, path in paths.items() if isinstance(path, str)}

    def refresh_tools(self, custom_paths: dict[str, str] | None = None) -> list[ToolStatusModel]:
        self.system_info = detect_system_environment()
        paths = self.load_custom_tool_paths() if custom_paths is None else custom_paths
        self.tool_statuses = detect_external_tools(paths)
        self.notify_data_updated("tools")
        return self.tool_statuses

    def get_tool_status(self, binary: str) -> ToolStatusModel | None:
        for t in self.tool_statuses:
            if t.binary == binary:
                return t
        return None

    def tool_path(self, binary: str) -> str:
        status = self.get_tool_status(binary)
        return status.path if status else ""
