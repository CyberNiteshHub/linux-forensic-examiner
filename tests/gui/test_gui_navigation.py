"""GUI smoke and navigation tests for Linux Forensics Suite."""

from __future__ import annotations

import json
import os
from pathlib import Path

from PySide6.QtCore import QEventLoop, QTimer, Qt
from PySide6.QtWidgets import QApplication, QDialog, QLineEdit, QMessageBox

from app.models.forensic_models import CaseModel, FindingModel, TimelineEventModel, ToolStatusModel
from main import build_context, build_main_window
from modules.ai_assistant.ai_service import build_offline_case_brief
from modules.reporting.report_service import collect_report_data
from ui.components.common_widgets import ForensicTable, export_multi_section_report, prompt_case_details_dialog


ALL_ROUTES = [
    "dashboard",
    "system_overview",
    "browser",
    "memory",
    "user_activity",
    "usb_devices",
    "network",
    "metadata",
    "steganography",
    "logs",
    "malware",
    "timeline",
    "ai_assistant",
    "reporting",
    "settings",
    "help",
]


def test_root_report_opens_as_desktop_user_only_when_readable(tmp_path: Path, monkeypatch) -> None:
    from types import SimpleNamespace

    from ui.components import desktop_files

    home = tmp_path / "desktop-user"
    desktop = home / "Desktop"
    desktop.mkdir(parents=True)
    report = desktop / "report.html"
    report.write_text("<p>Test report</p>", encoding="utf-8")
    private_report = tmp_path / "private-report.html"
    private_report.write_text("<p>Private report</p>", encoding="utf-8")
    user = desktop_files._DesktopUser("fixture", 1000, home)
    monkeypatch.setattr(desktop_files, "_running_as_linux_root", lambda: True)
    monkeypatch.setattr(desktop_files, "_desktop_user", lambda: user)
    monkeypatch.setattr(desktop_files, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(desktop_files.os, "access", lambda *_: True)
    checks = []
    launches = []
    warnings = []

    def run_check(command, **_kwargs):
        checks.append(command)
        return SimpleNamespace(returncode=int(command[-1] == str(private_report)))

    monkeypatch.setattr(desktop_files.subprocess, "run", run_check)
    monkeypatch.setattr(desktop_files, "_start_viewer", lambda command, *_args, **_kwargs: launches.append(command))
    monkeypatch.setattr(desktop_files.QMessageBox, "warning", lambda _parent, _title, message: warnings.append(message))
    assert desktop_files.report_save_directory() == desktop
    desktop_files.open_file_detached(report)
    desktop_files.open_file_detached(private_report)
    assert checks[0] == ["/usr/sbin/runuser", "-u", "fixture", "--", "/usr/bin/test", "-r", str(report)]
    assert launches == [["/usr/sbin/runuser", "-u", "fixture", "--", "/usr/bin/xdg-open", str(report)]]
    assert len(warnings) == 1 and "desktop user cannot access" in warnings[0]


def test_module_views_use_current_rows_and_full_case_data(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LFS_DB_PATH", str(tmp_path / "module_views.db"))
    app = QApplication.instance() or QApplication([])
    ctx = build_context()
    win = build_main_window(ctx)
    case_id = ctx.current_case_id

    def run_immediately(_module, _title, work, *, on_finished, **_kwargs):
        on_finished(work(lambda *_: None, lambda: False))

    monkeypatch.setattr(ctx.task_manager, "submit", run_immediately)
    monkeypatch.setattr(QMessageBox, "information", lambda *_: QMessageBox.StandardButton.Ok)
    ctx.triage_cache["browser"] = {"history": [{
        "browser": "Firefox", "visit_time_utc": "2026-01-02T10:00:00Z",
        "title": "Cached visit", "url": "https://example.invalid/fixture", "visit_count": 1, "suspicious": "",
    }]}
    ctx.notify_data_updated("full_triage")
    win.navigate_to("browser")
    assert win._pages["browser"].tbl_history.item(0, 2).text() == "Cached visit"

    events = [
        {"timestamp_utc": "2026-01-01T10:00:00Z", "message": "One", "raw_line": "RAW ONE"},
        {"timestamp_utc": "2026-01-02T10:00:00Z", "message": "Two", "raw_line": "RAW TWO"},
    ]
    monkeypatch.setattr("modules.logs.logs_page.query_systemd_journal", lambda: events)
    win.navigate_to("logs")
    logs = win._pages["logs"]
    logs._run_journal()
    logs.tbl.sortItems(0, Qt.SortOrder.DescendingOrder)
    logs.tbl.setCurrentCell(0, 0)
    assert logs.tbl.item(0, 6).text() == "Two"
    assert "RAW TWO" in logs.detail_box.toPlainText()
    assert ctx.db.count_timeline_events(case_id) == 2

    ctx.db.add_timeline_events([
        TimelineEventModel(
            case_id=case_id, timestamp_utc="2026-01-01T12:00:00Z",
            source_module="logs", category="Fixture", summary=f"Old record {idx}",
        )
        for idx in range(3000)
    ])
    win.navigate_to("timeline")
    timeline = win._pages["timeline"]
    timeline.ed_from.setText("2026-01-02")
    timeline.ed_to.setText("2026-01-02")
    timeline.refresh()
    assert [event["summary"] for event in timeline._events] == ["Two"]
    brief = build_offline_case_brief(ctx.db, case_id, "Two")
    assert "Timeline Events Recorded: 3002" in brief
    assert "Matching Timeline Events (1)" in brief

    win.navigate_to("usb_devices")
    usb = win._pages["usb_devices"]
    usb.tbl.populate([["Previous USB"]])
    monkeypatch.setattr("modules.usb_devices.usb_page.detect_live_usb_devices", lambda: [])
    usb._scan_live()
    assert usb.tbl.rowCount() == 0
    win.close()
    app.processEvents()


def test_full_triage_keeps_results_when_cron_access_is_denied(tmp_path: Path, monkeypatch) -> None:
    from modules.configuration_persistence.persistence_service import analyze_linux_configuration

    monkeypatch.setenv("LFS_DB_PATH", str(tmp_path / "partial.db"))
    app = QApplication.instance() or QApplication([])
    ctx = build_context()
    win = build_main_window(ctx)
    case_id = ctx.current_case_id
    root = tmp_path / "linux-root"
    denied = root / "var" / "spool" / "cron" / "crontabs"
    denied.mkdir(parents=True)
    (root / "etc").mkdir()
    (root / "etc" / "crontab").write_text("0 3 * * * root /usr/bin/true\n", encoding="utf-8")
    original_iterdir = Path.iterdir

    def limited_iterdir(directory: Path):
        if directory == denied:
            raise PermissionError(13, "Permission denied", str(denied))
        return original_iterdir(directory)

    def unavailable_users(_root):
        raise PermissionError(13, "Permission denied", "/home/restricted")

    monkeypatch.setattr(Path, "iterdir", limited_iterdir)
    module = "ui.pages.dashboard_page."
    monkeypatch.setattr(module + "analyze_linux_configuration", lambda _, **kwargs: analyze_linux_configuration(root, **kwargs))
    monkeypatch.setattr(module + "analyze_user_activity", unavailable_users)
    for name in (
        "collect_installed_software", "collect_running_processes", "collect_kernel_drivers",
        "collect_live_network_state", "collect_trash_files", "collect_user_media", "parse_usb_artifacts",
        "detect_live_usb_devices", "scan_malware_and_rootkit_indicators", "discover_browser_profiles",
    ):
        monkeypatch.setattr(module + name, lambda *_, **__: [])
    monkeypatch.setattr(module + "collect_full_system_info", lambda: {"hostname": "fixture"})
    monkeypatch.setattr(module + "analyze_linux_logs", lambda _: {"events": []})
    monkeypatch.setattr(module + "query_systemd_journal", lambda **_: [])
    monkeypatch.setattr(module + "analyze_linux_network_deep", lambda _: {})
    monkeypatch.setattr(
        ctx.task_manager, "submit",
        lambda _module, _title, work, *, on_finished, **_: on_finished(work(lambda *_: None, lambda: False)),
    )
    dialogs = []
    monkeypatch.setattr(QMessageBox, "information", lambda _parent, title, body: dialogs.append((title, body)))
    win._pages["dashboard"]._run_full_system_triage()

    scans = ctx.db.list_analysis_results(case_id)
    cron_scan = next(scan for scan in scans if "Startup and persistence" in scan["summary"])
    assert cron_scan["status"] == "Partial"
    assert "crontabs" in cron_scan["warnings"] and "permission denied" in cron_scan["warnings"]
    assert any(entry["name"] == "crontab" for entry in json.loads(cron_scan["raw_json"])["entries"])
    assert any(scan["module"] == "network" and scan["status"] == "Completed" for scan in scans)
    assert "Complete with Warnings" in dialogs[0][0]
    assert "crontabs" in dialogs[0][1] and "/home/restricted" in dialogs[0][1]

    # Exercise the checkbox without elevating either the test or the GUI.
    original_is_file = Path.is_file
    monkeypatch.setattr(Path, "is_file", lambda path: path == Path("/etc/passwd") or original_is_file(path))
    monkeypatch.setattr(module + "read_protected_crontabs", lambda: ({"fixture": (b"0 3 * * * /usr/bin/true\n", 0)}, []))
    dashboard = win._pages["dashboard"]
    dashboard.chk_protected_cron.setChecked(True)
    dashboard._run_full_system_triage()
    cron_scan = next(scan for scan in ctx.db.list_analysis_results(case_id) if "Startup and persistence" in scan["summary"])
    assert cron_scan["status"] == "Completed"
    assert "Protected cron files read: 1" in dialogs[-1][1]

    observed = "2026-01-02T10:00:00+00:00"
    monkeypatch.setattr(module + "analyze_user_activity", lambda _: {
        "users": [], "shell_history": [{"timestamp_utc": "", "command": "undated command"}],
        "auth_events": [
            {"raw_ts": observed, "source": "journalctl", "event_type": "Session Opened", "user": "fixture"},
            {"raw_ts": "Dec 31 23:00:00", "source": "/var/log/auth.log", "event_type": "Session Closed"},
        ],
        "utmp_records": [{"timestamp_utc": observed, "source_type": "wtmp", "record_type": "USER_PROCESS"}],
    })
    monkeypatch.setattr(module + "discover_browser_profiles", lambda _: [{"path": "/fixture", "browser": "Firefox"}])
    monkeypatch.setattr(module + "analyze_browser_profile", lambda *_: {"history": [
        {"visit_time_utc": observed, "browser": "Firefox", "url": "https://example.invalid/fixture"},
    ]})
    monkeypatch.setattr(module + "analyze_linux_logs", lambda _: {"events": [{"raw_ts": "", "message": "Undated file text"}]})
    monkeypatch.setattr(module + "query_systemd_journal", lambda **_: [{
        "timestamp_utc": observed, "category": "Test", "process": "fixture", "message": "Journal event",
        "source": "systemd-journal", "severity": "Info",
    }])
    dashboard._run_full_system_triage()
    dashboard._run_full_system_triage()
    timeline = ctx.db.query_timeline(case_id)
    assert len(timeline) == 5
    assert {event["category"] for event in timeline} == {"Session Opened", "Session Closed", "wtmp: USER_PROCESS", "Web Visit", "Test"}
    assert timeline[0]["timestamp_utc"] == "" and timeline[0]["original_timestamp"] == "Dec 31 23:00:00"
    assert dashboard.card_timeline.lbl_value.text() == "5"
    assert dashboard.tbl_timeline.rowCount() == 5
    win.close()
    app.processEvents()


def test_autodetected_logs_are_saved_with_explicit_time_hints(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LFS_DB_PATH", str(tmp_path / "archive.db"))
    app = QApplication.instance() or QApplication([])
    ctx = build_context()
    win = build_main_window(ctx)
    case_id = ctx.current_case_id
    archive = tmp_path / "archive.log"
    archive.write_text("Dec 31 23:30:00 host sshd[123]: Fixture entry\n", encoding="utf-8")
    from modules.logs.logs_service import analyze_linux_logs

    monkeypatch.setattr(
        "modules.logs.logs_page.analyze_linux_logs",
        lambda _target, year, **hints: analyze_linux_logs(archive, year, **hints),
    )
    monkeypatch.setattr(
        ctx.task_manager, "submit",
        lambda _module, _title, work, *, on_finished, **_: on_finished(work(lambda *_: None, lambda: False)),
    )
    win.navigate_to("logs")
    logs = win._pages["logs"]
    logs._auto_detect()
    assert "unresolved" in logs.tbl.item(0, 0).text()
    assert ctx.db.query_timeline(case_id)[0]["timestamp_utc"] == ""
    logs.ed_year.setText("2024")
    logs.ed_offset.setText("-02:00")
    logs._auto_detect()
    latest = ctx.db.query_timeline(case_id, newest_first=True)[0]
    assert latest["timestamp_utc"] == "2025-01-01T01:30:00+00:00"
    assert latest["original_timestamp"] == "Dec 31 23:30:00"
    assert len(ctx.db.list_analysis_results(case_id)) == 2
    win.close()
    app.processEvents()


def test_memory_export_uses_analyzed_source_and_configured_tool(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LFS_DB_PATH", str(tmp_path / "memory_source.db"))
    app = QApplication.instance() or QApplication([])
    ctx = build_context()
    tool = tmp_path / "custom-vol"
    tool.touch()
    ctx.tool_statuses = [ToolStatusModel(name="Volatility", binary="vol", category="Memory", path=str(tool))]
    win = build_main_window(ctx)
    first_dump = tmp_path / "first.raw"
    second_dump = tmp_path / "second.raw"
    first_dump.touch()
    second_dump.touch()
    commands = []

    def run_cli(command, **_kwargs):
        from subprocess import CompletedProcess
        commands.append(command)
        return CompletedProcess(command, 0, stdout='[{"target": "first.raw"}]', stderr="")

    monkeypatch.setattr("modules.memory.memory_service.run_safe_subprocess", run_cli)
    monkeypatch.setattr(
        ctx.task_manager, "submit",
        lambda _module, _title, work, *, on_finished, **_: on_finished(work(lambda *_: None, lambda: False)),
    )
    win.navigate_to("memory")
    memory = win._pages["memory"]
    memory.ed_dump.setText(str(first_dump))
    memory._run_vol()
    assert commands[0][0] == str(tool) and commands[0][2] == str(first_dump)
    memory.ed_dump.setText(str(second_dump))
    exports = []
    monkeypatch.setattr("modules.memory.memory_page.export_multi_section_report", lambda *args, **kwargs: exports.append((args, kwargs)))
    memory._export()
    assert str(first_dump) in exports[0][0][2] and str(second_dump) not in exports[0][0][2]
    assert "first.raw" in exports[0][1]["full_rows"]["vol"][0][2]
    win.close()
    app.processEvents()


def test_gui_all_pages_load_and_theme_toggles(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LFS_DB_PATH", str(tmp_path / "gui_test.db"))
    app = QApplication.instance() or QApplication([])
    ctx = build_context()
    win = build_main_window(ctx)

    for route in ALL_ROUTES:
        win.navigate_to(route)
        assert route in win._pages

    # Interactive workflow: create case -> activate -> verify dashboard, timeline, and report preview
    ctx.db.create_case(CaseModel(case_id="CASE-GUI-1", title="GUI Verification Case"))
    ctx.db.add_finding(
        FindingModel(
            case_id="CASE-GUI-1",
            module="logs",
            category="Auth",
            title="Failed SSH login",
            description="Repeated failed SSH attempts",
            severity="Medium",
            source_ref="/var/log/auth.log",
        )
    )
    ctx.db.add_timeline_events([
        TimelineEventModel(
            case_id="CASE-GUI-1",
            timestamp_utc="2026-12-09T12:00:00+00:00",
            source_module="logs",
            category="Auth",
            summary="Failed SSH attempt",
        )
    ])
    win.refresh_case_selector()
    ctx.set_current_case("CASE-GUI-1")
    win.navigate_to("dashboard")
    assert win._pages["dashboard"].card_findings.lbl_value.text() == "1"

    win.navigate_to("timeline")
    assert win._pages["timeline"].tbl.rowCount() == 1

    win.navigate_to("reporting")
    win._pages["reporting"]._preview()
    assert "CASE-GUI-1" in win._pages["reporting"].preview.toPlainText()

    win._toggle_theme()
    assert win._current_theme in ("dark", "light")
    win.close()
    app.processEvents()


def test_dashboard_uses_scoped_counts_and_latest_timeline(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LFS_DB_PATH", str(tmp_path / "dashboard.db"))
    app = QApplication.instance() or QApplication([])
    ctx = build_context()
    win = build_main_window(ctx)
    case_id = ctx.current_case_id
    dashboard = win._pages["dashboard"]

    for module, severity in (("system_overview", "Critical"), ("configuration_persistence", "High"), ("logs", "Medium")):
        ctx.db.add_finding(FindingModel(
            case_id=case_id, module=module, category="Fixture", title=severity, description="", severity=severity,
        ))
    ctx.db.record_analysis_result(case_id, "metadata", "Saved scan", {"files": []})
    ctx.db.create_case(CaseModel(case_id="OTHER", title="Other workspace"))
    ctx.db.record_analysis_result("OTHER", "browser", "Other scan", {})
    ctx.triage_cache["media"] = []
    ctx.triage_cache["persistence"] = {}
    ctx.db.add_timeline_events([
        TimelineEventModel(
            case_id=case_id, source_module="logs", category="Fixture",
            timestamp_utc=f"2026-01-{day:02}T00:00:00+00:00", summary=f"Event {day}",
        )
        for day in range(1, 31)
    ])
    ctx.notify_data_updated()
    assert dashboard.card_alerts.lbl_value.text() == "3"
    dashboard.cmb_sev.setCurrentText("Critical")
    assert dashboard.tbl_findings.rowCount() == 1
    assert dashboard.tbl_findings.item(0, 3).text() == "Critical"
    assert dashboard.card_modules.lbl_value.text() == "3"
    assert dict(dashboard.chart_modules._items) == {"system_triage": 2, "logs": 1}
    assert dashboard.card_timeline.lbl_value.text() == "30"
    assert dashboard.tbl_timeline.rowCount() == 25
    assert dashboard.tbl_timeline.item(0, 3).text() == "Event 30"
    assert dashboard.tbl_timeline.item(24, 3).text() == "Event 6"
    assert ctx.db.query_timeline(case_id, limit=1)[0]["summary"] == "Event 1"

    tools = [
        ToolStatusModel(name="Ready", binary="ready", category="Fixture", status="Available"),
        ToolStatusModel(name="Broken", binary="broken", category="Fixture", status="Partially Supported"),
        ToolStatusModel(name="Missing", binary="absent", category="Fixture"),
    ]
    monkeypatch.setattr("app.core.app_context.detect_external_tools", lambda _: tools)
    ctx.refresh_tools()
    assert dashboard.card_tools.lbl_value.text() == "1 / 3"
    assert "(1): broken" in dashboard.lbl_env.text()
    assert "(1): absent" in dashboard.lbl_env.text()
    win.close()
    app.processEvents()


def test_dashboard_normalizes_mixed_timeline_timestamps(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LFS_DB_PATH", str(tmp_path / "mixed_timeline.db"))
    app = QApplication.instance() or QApplication([])
    ctx = build_context()
    win = build_main_window(ctx)
    case_id = ctx.current_case_id
    items = [
        ("2026-01-16T00:30:00+05:30", "19 UTC"),
        ("2026-01-15T20:00:00Z", "20 UTC"),
        ("2026-01-15 21:00:00", "21 UTC"),
        ("unknown", "Unknown time"),
    ]
    ctx.db.add_timeline_events([
        TimelineEventModel(
            case_id=case_id, timestamp_utc=timestamp, source_module="logs", category="Fixture", summary=summary,
        )
        for timestamp, summary in items
    ])
    ctx.notify_data_updated()
    latest = ctx.db.query_timeline(case_id, limit=2, newest_first=True)
    assert [event["summary"] for event in latest] == ["21 UTC", "20 UTC"]
    table = win._pages["dashboard"].tbl_timeline
    assert [table.item(row, 3).text() for row in range(4)] == ["21 UTC", "20 UTC", "19 UTC", "Unknown time"]
    assert table.item(2, 0).text() == "2026-01-15T19:00:00"
    assert table.item(3, 0).text() == ""
    assert ctx.db.query_timeline(case_id)[1]["original_timestamp"] == items[0][0]
    win.close()
    app.processEvents()


def test_saved_tool_paths_loaded_at_startup_and_recheck(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LFS_DB_PATH", str(tmp_path / "tools.db"))
    first = build_context()
    paths = {"vol": str(tmp_path / "custom-vol")}
    first.db.set_setting("custom_tool_paths", json.dumps({**paths, "invalid": None}))
    calls = []

    def detect(paths):
        calls.append(paths)
        return []

    monkeypatch.setattr("app.core.app_context.detect_external_tools", detect)
    reopened = build_context()
    reopened.refresh_tools()
    assert calls == [paths, paths]
    reopened.db.set_setting("custom_tool_paths", "[]")
    reopened.refresh_tools()
    assert calls[-1] == {}


def test_dashboard_task_counts_refresh_after_finish_and_failure(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LFS_DB_PATH", str(tmp_path / "tasks.db"))
    app = QApplication.instance() or QApplication([])
    ctx = build_context()
    win = build_main_window(ctx)
    case_id = ctx.current_case_id
    dashboard = win._pages["dashboard"]
    loop = QEventLoop()
    timeout = QTimer()
    timeout.setSingleShot(True)
    timeout.timeout.connect(loop.quit)
    ctx.task_manager.active_count_changed.connect(lambda count: loop.quit() if count == 0 else None)

    def wait_for_task() -> None:
        timeout.start(5000)
        if ctx.task_manager.active_count():
            loop.exec()
        assert timeout.isActive()
        timeout.stop()

    def failed_task(**_callbacks):
        raise RuntimeError("Expected task failure")

    ctx.task_manager.submit("logs", "Failure fixture", failed_task, case_id=case_id)
    assert dashboard.card_tasks.lbl_value.text() == "0 / 1"
    wait_for_task()
    assert dashboard.card_tasks.lbl_value.text() == "0 / 0"

    def save_result(_result) -> None:
        ctx.db.record_analysis_result(case_id, "logs", "Successful scan", {})

    ctx.task_manager.submit("logs", "Success fixture", lambda **_: None, case_id=case_id, on_finished=save_result)
    wait_for_task()
    assert dashboard.card_tasks.lbl_value.text() == "1 / 0"
    assert dashboard.card_modules.lbl_value.text() == "1"
    win.close()
    app.processEvents()


def test_reopening_app_starts_a_clean_case_for_exports(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LFS_DB_PATH", str(tmp_path / "restart.db"))
    app = QApplication.instance() or QApplication([])
    first_ctx = build_context()
    first_win = build_main_window(first_ctx)
    first_id = first_ctx.current_case_id
    first_ctx.db.update_case(first_id, title="Previous investigation", investigator_name="Previous investigator")
    first_ctx.db.set_setting("report_case_ref", "PREVIOUS-REF")
    first_ctx.db.set_setting(f"report_case_ref:{first_id}", "PREVIOUS-REF")
    first_ctx.db.record_report(first_id, "Previous report", "PDF", str(tmp_path / "old.pdf"), "")
    first_win.close()

    ctx = build_context()
    win = build_main_window(ctx)
    case_id = ctx.current_case_id
    assert case_id != first_id
    assert win.lbl_status.text() == "Workspace ready"
    assert ctx.db.get_case(first_id)["title"] == "Previous investigation"

    forms = []

    def reject_dialog(dialog):
        forms.append([field.text() for field in dialog.findChildren(QLineEdit)])
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(QDialog, "exec", reject_dialog)
    win.navigate_to("reporting")
    reporting = win._pages["reporting"]
    reporting._generate()
    export_multi_section_report(
        reporting, "Test module", "", [], [("findings", "Findings", ForensicTable(["Value"]))], "test"
    )
    assert len(forms) == 2
    for fields in forms:
        assert fields[:2] == [case_id, "Linux Investigation"]
        assert "Previous investigator" not in fields

    def accept_details(dialog):
        dialog.findChildren(QLineEdit)[0].setText("CURRENT-REF")
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(QDialog, "exec", accept_details)
    prompt_case_details_dialog(win, ctx.db, case_id)
    assert collect_report_data(ctx.db, case_id, [], {})["case"]["case_id"] == "CURRENT-REF"
    assert collect_report_data(ctx.db, first_id, [], {})["case"]["case_id"] == "PREVIOUS-REF"
    assert reporting.tbl_reports.rowCount() == 0
    reporting.chk_all_history.setChecked(True)
    assert reporting.tbl_reports.item(0, 1).text() == "Previous report"
    win.close()
    app.processEvents()
