"""Application configuration and directory paths for Linux Forensics Suite."""

from __future__ import annotations

import os
from pathlib import Path
from dataclasses import dataclass, field


APP_NAME = "Linux Forensic Examiner"
APP_SHORT_NAME = "LFE"
APP_VERSION = "1.0.0"
APP_TAGLINE = "Digital Forensics & Incident Investigation Suite"

BASE_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = BASE_DIR / "assets"
LOGO_PATH = ASSETS_DIR / "logo.png"
BACKGROUND_PATH = ASSETS_DIR / "background.png"
DATABASE_DIR = BASE_DIR / "database"
EVIDENCE_DIR = BASE_DIR / "evidence"
CASES_DIR = EVIDENCE_DIR / "cases"
WORKING_DIR = EVIDENCE_DIR / "working"
EXTRACTED_DIR = EVIDENCE_DIR / "extracted"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"

DEFAULT_DB_PATH = DATABASE_DIR / "forensics_suite.db"
DEFAULT_LOG_PATH = LOGS_DIR / "forensics_suite.log"


@dataclass
class AppConfig:
    """Runtime configuration for the application."""

    app_name: str = APP_NAME
    version: str = APP_VERSION
    base_dir: Path = BASE_DIR
    db_path: Path = DEFAULT_DB_PATH
    evidence_dir: Path = EVIDENCE_DIR
    cases_dir: Path = CASES_DIR
    working_dir: Path = WORKING_DIR
    extracted_dir: Path = EXTRACTED_DIR
    reports_dir: Path = REPORTS_DIR
    logs_dir: Path = LOGS_DIR
    theme: str = "dark"
    timezone: str = "UTC"
    max_concurrent_tasks: int = 4
    hash_algorithms: list[str] = field(default_factory=lambda: ["sha256", "md5", "sha1"])
    ai_offline_mode: bool = True
    ai_external_consent: bool = False
    ai_local_endpoint: str = "http://localhost:11434/api/generate"
    ai_local_model: str = "llama3"

    def ensure_directories(self) -> None:
        """Create required application directories if they do not exist."""
        for directory in (
            self.db_path.parent,
            self.evidence_dir,
            self.cases_dir,
            self.working_dir,
            self.extracted_dir,
            self.reports_dir,
            self.logs_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


def get_default_config() -> AppConfig:
    """Return a default AppConfig with directories ensured."""
    db_override = os.environ.get("LFS_DB_PATH")
    cfg = AppConfig()
    if db_override:
        cfg.db_path = Path(db_override)
    cfg.ensure_directories()
    return cfg
