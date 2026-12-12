"""Structured logging configuration for Linux Forensics Suite."""

from __future__ import annotations

import json
import logging
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Deque


class RingBufferHandler(logging.Handler):
    """In-memory ring buffer handler so the GUI can display recent logs."""

    def __init__(self, maxlen: int = 500) -> None:
        super().__init__()
        self.records: Deque[dict] = deque(maxlen=maxlen)

    def emit(self, record: logging.LogRecord) -> None:
        entry = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        self.records.append(entry)


class JsonLineFormatter(logging.Formatter):
    """Structured JSON-line formatter for forensic application logs."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


_RING_HANDLER = RingBufferHandler()


def setup_logging(log_path: Path, level: int = logging.INFO) -> RingBufferHandler:
    """Configure root logger with console, file, and ring buffer handlers."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger("lfs")
    root.setLevel(level)
    if not root.handlers:
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
        file_handler.setFormatter(JsonLineFormatter())
        root.addHandler(file_handler)

        console_handler = logging.StreamHandler()
        console_handler.setFormatter(
            logging.Formatter("[%(asctime)s] %(levelname)s %(name)s: %(message)s")
        )
        root.addHandler(console_handler)
        root.addHandler(_RING_HANDLER)
    return _RING_HANDLER


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced logger."""
    return logging.getLogger(f"lfs.{name}")


def get_recent_logs() -> list[dict]:
    """Return recent structured log entries from the ring buffer."""
    return list(_RING_HANDLER.records)
