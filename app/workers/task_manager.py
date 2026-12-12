"""Background task manager built on QThreadPool and QRunnable."""

from __future__ import annotations

import traceback
import uuid
from typing import Any, Callable

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal

from app.core.logging_config import get_logger
from app.database.db_manager import DatabaseManager

logger = get_logger("workers")


class TaskCancelledError(Exception):
    """Raised when a worker is cancelled by the investigator."""


class TaskSignals(QObject):
    """Qt signals emitted by background forensic tasks."""

    started = Signal(str, str)
    progress = Signal(str, int, str)
    finished = Signal(str, object)
    failed = Signal(str, str)


class ForensicWorker(QRunnable):
    """Reusable QRunnable wrapping a Python callable with progress & cancellation."""

    def __init__(
        self,
        task_id: str,
        module: str,
        title: str,
        fn: Callable[..., Any],
        args: tuple = (),
        kwargs: dict | None = None,
    ) -> None:
        super().__init__()
        self.task_id = task_id
        self.module = module
        self.title = title
        self.fn = fn
        self.args = args
        self.kwargs = kwargs or {}
        self.signals = TaskSignals()
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def is_cancelled(self) -> bool:
        return self._cancelled

    def report_progress(self, percent: int, message: str = "") -> None:
        if self._cancelled:
            raise TaskCancelledError("Task cancelled by investigator.")
        self.signals.progress.emit(self.task_id, max(0, min(100, percent)), message)

    def run(self) -> None:
        self.signals.started.emit(self.task_id, self.title)
        try:
            result = self.fn(
                *self.args,
                progress_cb=self.report_progress,
                is_cancelled=self.is_cancelled,
                **self.kwargs,
            )
            self.signals.finished.emit(self.task_id, result)
        except TaskCancelledError as exc:
            logger.warning("Task %s cancelled: %s", self.task_id, exc)
            self.signals.failed.emit(self.task_id, str(exc))
        except Exception as exc:
            tb = traceback.format_exc()
            logger.error("Task %s failed: %s\n%s", self.task_id, exc, tb)
            self.signals.failed.emit(self.task_id, f"{exc}")


class BackgroundTaskManager(QObject):
    """Coordinates background forensic tasks without freezing the Qt GUI."""

    task_started = Signal(str, str)
    task_progress = Signal(str, int, str)
    task_completed = Signal(str, object)
    task_failed = Signal(str, str)
    active_count_changed = Signal(int)

    def __init__(self, db: DatabaseManager, max_threads: int = 4) -> None:
        super().__init__()
        self.db = db
        self.pool = QThreadPool.globalInstance()
        self.pool.setMaxThreadCount(max_threads)
        self._active_workers: dict[str, ForensicWorker] = {}

    def submit(
        self,
        module: str,
        title: str,
        fn: Callable[..., Any],
        case_id: str = "",
        evidence_id: str = "",
        args: tuple = (),
        kwargs: dict | None = None,
        on_finished: Callable[[object], None] | None = None,
        on_failed: Callable[[str], None] | None = None,
        on_progress: Callable[[int, str], None] | None = None,
    ) -> str:
        task_id = f"TASK-{uuid.uuid4().hex[:10].upper()}"
        self.db.upsert_task(
            task_id=task_id,
            module=module,
            title=title,
            status="Queued",
            progress=0,
            case_id=case_id,
            evidence_id=evidence_id,
        )
        worker = ForensicWorker(task_id, module, title, fn, args=args, kwargs=kwargs)
        self._active_workers[task_id] = worker

        def _handle_started(tid: str, ttitle: str) -> None:
            self.db.upsert_task(tid, module, ttitle, "Running", 0, case_id, evidence_id)
            self.task_started.emit(tid, ttitle)

        def _handle_progress(tid: str, pct: int, msg: str) -> None:
            self.task_progress.emit(tid, pct, msg)
            if on_progress:
                on_progress(pct, msg)

        def _handle_finished(tid: str, result: object) -> None:
            self._active_workers.pop(tid, None)
            self.db.upsert_task(tid, module, title, "Completed", 100, case_id, evidence_id)
            self.task_completed.emit(tid, result)
            try:
                if on_finished:
                    on_finished(result)
            finally:
                self.active_count_changed.emit(len(self._active_workers))

        def _handle_failed(tid: str, err: str) -> None:
            self._active_workers.pop(tid, None)
            status = "Cancelled" if "cancelled" in err.lower() else "Failed"
            self.db.upsert_task(tid, module, title, status, 0, case_id, evidence_id, error_message=err)
            self.task_failed.emit(tid, err)
            self.active_count_changed.emit(len(self._active_workers))
            if on_failed:
                on_failed(err)

        worker.signals.started.connect(_handle_started)
        worker.signals.progress.connect(_handle_progress)
        worker.signals.finished.connect(_handle_finished)
        worker.signals.failed.connect(_handle_failed)

        self.active_count_changed.emit(len(self._active_workers))
        self.pool.start(worker)
        return task_id

    def cancel_task(self, task_id: str) -> bool:
        worker = self._active_workers.get(task_id)
        if worker:
            worker.cancel()
            return True
        return False

    def active_count(self) -> int:
        return len(self._active_workers)
