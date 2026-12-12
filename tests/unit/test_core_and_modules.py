"""Unit and integration tests for Linux Forensics Suite core & forensic modules."""

from __future__ import annotations

from pathlib import Path

from app.database.db_manager import DatabaseManager
from app.integrations.tool_manager import detect_external_tools, detect_system_environment
from app.models.forensic_models import CaseModel, EvidenceItemModel, FindingModel, TimelineEventModel
from app.security.forensic_security import calculate_file_hashes, create_working_copy, validate_safe_path
from modules.ai_assistant.ai_service import build_offline_case_brief
from modules.browser.browser_service import analyze_browser_profile, discover_browser_profiles
from modules.configuration_persistence.persistence_service import analyze_linux_configuration
from modules.filesystem.fs_service import (
    carve_signatures_from_image,
    enumerate_directory_tree,
    parse_disk_image_partitions,
    parse_ext4_superblock,
)
from modules.logs.logs_service import analyze_linux_logs
from modules.malware.malware_service import parse_elf_static, scan_suspicious_staging_dirs
from modules.metadata.metadata_service import inspect_file_metadata
from modules.network.network_service import analyze_pcap
from modules.reporting.bundle_service import export_forensic_bundle_zip, import_forensic_bundle_zip
from modules.reporting.report_service import export_report
from modules.steganography.stego_service import analyze_steganography
from modules.system_triage.triage_service import (
    collect_full_system_info,
    collect_trash_files,
    collect_user_media,
)
from modules.usb_devices.usb_service import parse_usb_artifacts
from modules.user_activity.user_activity_service import (
    LASTLOG_STRUCT,
    UTMP_STRUCT,
    analyze_user_activity,
    parse_lastlog,
    parse_utmp_wtmp_btmp,
)
from tests.fixtures.synthetic_builder import (
    build_synthetic_linux_root,
    build_synthetic_mbr_ext4_image,
    build_synthetic_pcap,
    build_synthetic_png_with_trailing,
)


def test_database_case_isolation_and_audit_chain(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "test.db")
    db.create_case(CaseModel(case_id="CASE-A", title="Alpha"))
    db.create_case(CaseModel(case_id="CASE-B", title="Beta"))

    db.add_finding(FindingModel(case_id="CASE-A", module="logs", category="Auth", title="SSH Brute Force", description="desc"))
    assert len(db.list_findings("CASE-A")) == 1
    assert len(db.list_findings("CASE-B")) == 0

    ok, count, _ = db.verify_audit_chain()
    assert ok is True
    assert count >= 2


def test_security_hashing_and_working_copy(tmp_path: Path) -> None:
    src = tmp_path / "orig.bin"
    src.write_bytes(b"forensic-evidence-data")
    hashes = calculate_file_hashes(src, ("sha256", "md5", "sha1"))
    assert len(hashes["sha256"]) == 64

    cp = create_working_copy(src, tmp_path / "working", "CASE-1")
    assert cp.exists()
    assert calculate_file_hashes(cp, ("sha256",))["sha256"] == hashes["sha256"]
    validate_safe_path(cp, tmp_path / "working")


def test_filesystem_image_and_tree(tmp_path: Path) -> None:
    img = build_synthetic_mbr_ext4_image(tmp_path / "disk.dd")
    res = parse_disk_image_partitions(img)
    assert res["partition_scheme"] == "MBR"
    assert len(res["partitions"]) == 1
    assert res["partitions"][0]["filesystem"] == "EXT4"

    root = build_synthetic_linux_root(tmp_path)
    tree = enumerate_directory_tree(root, compute_hashes=True)
    assert tree["total_files"] >= 10


def test_optional_protected_cron_authorization(tmp_path: Path, monkeypatch) -> None:
    from io import BytesIO
    from tarfile import TarInfo, open as open_tar
    from types import SimpleNamespace

    from modules.configuration_persistence import protected_cron

    spool = tmp_path / "var" / "spool" / "cron" / "crontabs"
    spool.mkdir(parents=True)
    original_iterdir = Path.iterdir

    def limited_iterdir(path):
        if path == spool:
            raise PermissionError(13, "Permission denied", str(spool))
        return original_iterdir(path)

    monkeypatch.setattr(Path, "iterdir", limited_iterdir)
    monkeypatch.setattr(protected_cron, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(protected_cron, "os", SimpleNamespace(X_OK=1, access=lambda *_: True))
    payload = b"0 5 * * * /usr/bin/true\n"
    archive = BytesIO()
    with open_tar(fileobj=archive, mode="w") as bundle:
        member = TarInfo("crontabs/fixture")
        member.mtime = 12345
        member.size = len(payload)
        bundle.addfile(member, BytesIO(payload))
    calls = []

    def read_archive(command):
        calls.append(command)
        return 0, archive.getvalue(), ""

    monkeypatch.setattr(protected_cron, "_read_archive", read_archive)
    assert analyze_linux_configuration(tmp_path)["warnings"]
    assert calls == []
    result = analyze_linux_configuration(tmp_path, protected_cron_reader=protected_cron.read_protected_crontabs)
    assert len(calls) == 1
    assert calls[0][:2] == ["/usr/bin/pkexec", "--disable-internal-agent"]
    assert calls[0][-3:] == ["--directory=/var/spool/cron", "--", "crontabs"]
    assert result["warnings"] == [] and result["protected_crontabs_read"] == 1
    assert result["entries"][0]["source_path"] == str(spool / "fixture")
    assert result["entries"][0]["sha256"]

    monkeypatch.setattr(protected_cron, "_read_archive", lambda _: (126, b"", ""))
    cancelled = analyze_linux_configuration(tmp_path, protected_cron_reader=protected_cron.read_protected_crontabs)
    assert cancelled["protected_crontabs_read"] == 0
    assert any("cancelled" in warning for warning in cancelled["warnings"])
    assert any("permission denied" in warning for warning in cancelled["warnings"])


def test_persistence_user_usb_logs_browser(tmp_path: Path) -> None:
    root = build_synthetic_linux_root(tmp_path)

    pers = analyze_linux_configuration(root)
    names = [e["name"] for e in pers["entries"]]
    assert "ld.so.preload" in names
    assert "telemetry.service" in names
    assert any(e["risk"] == "High" for e in pers["entries"])

    ua = analyze_user_activity(root)
    assert len(ua["users"]) == 2
    assert len(ua["shell_history"]) >= 3
    assert len(ua["auth_events"]) == 3

    usb = parse_usb_artifacts(root)
    assert len(usb) == 1
    assert usb[0]["vendor_id"] == "0781"
    assert usb[0]["serial"] == "4C53000123456"

    logs = analyze_linux_logs(root)
    assert logs["total_events"] >= 5

    profs = discover_browser_profiles(root)
    assert len(profs) == 1
    b_res = analyze_browser_profile(Path(profs[0]["path"]), "Firefox")
    assert len(b_res["history"]) == 1
    assert b_res["history"][0]["suspicious"] != ""
    assert len(b_res["top_domains"]) == 1
    assert b_res["top_domains"][0]["domain"] == "198.51.100.10"


def test_network_metadata_stego_malware(tmp_path: Path) -> None:
    root = build_synthetic_linux_root(tmp_path)
    pcap = build_synthetic_pcap(tmp_path / "cap.pcap")
    net = analyze_pcap(pcap)
    assert net["total_packets"] == 2
    assert not net["truncated"]
    limited = analyze_pcap(pcap, max_packets=1)
    assert limited["total_packets"] == 1 and limited["truncated"] and limited["warnings"]
    assert len(net["dns"]) == 1
    assert len(net["http"]) == 1
    assert len(net["suspicious"]) == 1

    png = build_synthetic_png_with_trailing(tmp_path / "stego.png")
    meta = inspect_file_metadata(png)
    assert meta["magic_type"] == "PNG Image"
    assert meta["extension_mismatch"] is False

    stego = analyze_steganography(png, extract_dir=tmp_path / "ext")
    assert any(f["check"] == "PNG Trailing Data" for f in stego["findings"])
    assert stego["extracted_files"] == []
    first = analyze_steganography(png, extract_dir=tmp_path / "ext", run_extract=True)
    second = analyze_steganography(png, extract_dir=tmp_path / "ext", run_extract=True)
    first_path = Path(first["extracted_files"][0]["path"])
    second_path = Path(second["extracted_files"][0]["path"])
    assert first_path != second_path
    assert first_path.read_bytes() == second_path.read_bytes()

    elf_path = root / "tmp" / "agent"
    mal = parse_elf_static(elf_path)
    assert mal["is_elf"] is True
    assert mal["elf_info"]["class"] == "ELF64"
    staging = scan_suspicious_staging_dirs(root)
    assert len(staging) == 1


def test_ai_and_reporting_end_to_end(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "rep.db")
    db.create_case(CaseModel(case_id="CASE-RPT", title="Synthetic Incident"))
    ev_file = tmp_path / "evidence.txt"
    ev_file.write_text("sample", encoding="utf-8")
    sha = calculate_file_hashes(ev_file, ("sha256",))["sha256"]
    db.register_evidence(
        EvidenceItemModel(
            evidence_id="EV-1",
            case_id="CASE-RPT",
            name="evidence.txt",
            source_path=str(ev_file),
            sha256=sha,
            verified=True,
        )
    )
    db.add_finding(
        FindingModel(
            case_id="CASE-RPT",
            module="configuration_persistence",
            category="Dynamic Library Persistence",
            title="ld.so.preload present <script>&test",
            description="Preloads /tmp/.libhook.so & executes <payload>",
            severity="High",
            source_ref="/etc/ld.so.preload",
        )
    )
    db.add_timeline_events([
        TimelineEventModel(
            case_id="CASE-RPT",
            timestamp_utc="2026-12-09T10:15:01+00:00",
            source_module="logs",
            category="SSH Login",
            summary="Accepted publickey for analyst",
        )
    ])

    brief = build_offline_case_brief(db, "CASE-RPT", "ld.so.preload")
    assert "ld.so.preload" in brief

    tools = detect_external_tools()
    sys_info = detect_system_environment()
    pdf_out, pdf_sha = export_report(db, "CASE-RPT", "PDF", tmp_path / "report.pdf", tools, sys_info)
    html_out, _ = export_report(db, "CASE-RPT", "HTML", tmp_path / "report.html", tools, sys_info)
    csv_out, _ = export_report(db, "CASE-RPT", "CSV", tmp_path / "report.csv", tools, sys_info)
    json_out, _ = export_report(db, "CASE-RPT", "JSON", tmp_path / "report.json", tools, sys_info)

    assert pdf_out.is_file() and pdf_out.stat().st_size > 500
    assert len(pdf_sha) == 64
    assert html_out.is_file()
    assert csv_out.is_file()
    assert json_out.is_file()


def test_live_capture_requests_permission_only_after_denial(tmp_path: Path, monkeypatch) -> None:
    from subprocess import CompletedProcess
    from types import SimpleNamespace
    from unittest.mock import Mock

    import pytest
    import scapy.all as scapy

    from modules.network import live_capture

    fixture = build_synthetic_pcap(tmp_path / "fixture.pcap")
    working = tmp_path / "working"
    monkeypatch.setattr(live_capture, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(live_capture, "os", SimpleNamespace(access=lambda *_: True, F_OK=0, X_OK=1, environ={}))
    monkeypatch.setattr(live_capture.socket, "if_nametoindex", lambda name: {"eth0": 2}[name])
    monkeypatch.setattr(scapy, "conf", SimpleNamespace(iface=SimpleNamespace(network_name="eth0")))
    sniff = Mock(side_effect=PermissionError("Operation not permitted"))
    monkeypatch.setattr(scapy, "sniff", sniff)
    calls = []
    status = 0

    def run(args, **kwargs):
        calls.append(args)
        if args[0] == "/usr/bin/dumpcap":
            return CompletedProcess(args, 1, stderr=b"Permission denied")
        if status == 0:
            kwargs["stdout"].write(fixture.read_bytes())
        return CompletedProcess(args, status, stderr=b"")

    monkeypatch.setattr(live_capture.subprocess, "run", run)
    result = live_capture.capture_live_packets(working, lambda *_: None)
    assert calls == [
        ["/usr/bin/dumpcap", "-q", "-p", "-i", "eth0", "-a", "duration:10", "-c", "500", "-P", "-w", "-"],
        ["/usr/bin/pkexec", "--disable-internal-agent", *calls[0]],
    ]
    assert result["capture_engine"] == "dumpcap (Polkit)"
    assert result["total_packets"] > 0
    saved = Path(result["captured_path"])
    assert saved.read_bytes() == fixture.read_bytes()

    status = 126
    with pytest.raises(InterruptedError, match="cancelled"):
        live_capture.capture_live_packets(working, lambda *_: None)
    assert list(working.iterdir()) == [saved]

    calls.clear()
    sniff.side_effect = None
    sniff.return_value = scapy.rdpcap(str(fixture))
    result = live_capture.capture_live_packets(working, lambda *_: None)
    assert result["capture_engine"] == "Scapy"
    assert calls == []


def test_combined_pdf_contains_selected_scan_details_and_full_timeline(tmp_path: Path) -> None:
    from pypdf import PdfReader

    from modules.reporting.report_data import record_triage_results

    db = DatabaseManager(tmp_path / "combined.db")
    db.create_case(CaseModel(case_id="CASE-PDF", title="Combined scan drill"))
    record_triage_results(
        db, "CASE-PDF",
        {
            "system_overview": {"apps": [{"name": "SYSTEM-APP-FROM-TRIAGE"}]},
            "persistence": {"entries": [{"name": "STARTUP-ENTRY-FROM-TRIAGE"}]},
            "browser": {"history": [{"url": "BROWSER-HISTORY-FROM-TRIAGE"}]},
        },
        "Dashboard Auto-Triage",
    )
    db.record_analysis_result(
        "CASE-PDF", "system_overview", "Repeat system scan",
        {"apps": [{"name": "SYSTEM-APP-FROM-TRIAGE"}]},
    )
    db.record_analysis_result("CASE-PDF", "notes", "Unselected scan", {"token": "UNSELECTED-SCAN"})
    db.add_finding(FindingModel(
        case_id="CASE-PDF", module="configuration_persistence", category="Startup",
        title="STARTUP-FINDING", description="Observed startup artifact", severity="High",
    ))
    db.add_timeline_events([
        TimelineEventModel(
            case_id="CASE-PDF", timestamp_utc="2026-12-10T11:15:01Z",
            source_module="logs", category="Login", summary=f"RECORDED-EVENT-{index:03d}",
            source_ref="/var/log/distinct.log", marker="REVIEW-MARKER",
        )
        for index in range(251)
    ])
    db.add_timeline_events([TimelineEventModel(
        case_id="CASE-PDF", timestamp_utc="2026-12-11T11:15:01Z",
        source_module="browser", category="Visit", summary="UNSELECTED-TIMELINE",
    )])
    out, _ = export_report(
        db, "CASE-PDF", "PDF", tmp_path / "combined.pdf", [], {},
        selected_modules=["system_triage", "logs", "memory"],
    )
    pdf = PdfReader(out)
    text = "\n".join(page.extract_text() for page in pdf.pages)
    assert pdf.pages[0].get("/Annots")  # Table of contents contains clickable destinations.
    for expected in (
        "SYSTEM-APP-FROM-TRIAGE", "STARTUP-ENTRY-FROM-TRIAGE", "STARTUP-FINDING",
        "SELECTED MODULE RESULTS", "RECORDED-EVENT-000", "RECORDED-EVENT-250",
        "/var/log/distinct.log", "REVIEW-MARKER", "No detailed scan results saved for this module.",
    ):
        assert expected.lower() in text.lower()
    for excluded in ("BROWSER-HISTORY-FROM-TRIAGE", "UNSELECTED-TIMELINE", "UNSELECTED-SCAN"):
        assert excluded not in text
    assert text.count("SYSTEM-APP-FROM-TRIAGE") == 1
    assert "Same records as scan" in text


def test_ext4_superblock_carving_utmp_and_tls_sni(tmp_path: Path) -> None:
    import struct
    from scapy.all import Ether, IP, TCP, Raw, wrpcap  # type: ignore

    # 1. EXT4 superblock + journal metadata
    img = build_synthetic_mbr_ext4_image(tmp_path / "ext4_disk.dd")
    sb = parse_ext4_superblock(img, 2048 * 512)
    assert sb["ext4_extents"] is True
    assert sb["block_size"] == 1024

    # 2. Signature carving (embedded PNG inside raw blob)
    png_file = build_synthetic_png_with_trailing(tmp_path / "embed.png")
    blob = tmp_path / "raw_blob.dd"
    blob.write_bytes(b"\x00" * 1024 + png_file.read_bytes() + b"\x00" * 1024)
    carved = carve_signatures_from_image(blob, tmp_path / "carved")
    assert len(carved) == 1
    assert carved[0]["type"] == "PNG"

    # 3. Binary wtmp & lastlog parsing
    root = tmp_path / "bin_root"
    (root / "var" / "log").mkdir(parents=True)
    wtmp_rec = UTMP_STRUCT.pack(
        7, 1337, b"pts/0", b"ts/0", b"analyst", b"192.0.2.50",
        0, 0, 1, 1733700000, 0, 0, 0, 0, 0, b"\x00" * 20
    )
    (root / "var" / "log" / "wtmp").write_bytes(wtmp_rec)
    utmp_rows = parse_utmp_wtmp_btmp(root)
    assert len(utmp_rows) == 1
    assert utmp_rows[0]["user"] == "analyst"
    assert utmp_rows[0]["record_type"] == "USER_PROCESS"

    ll_rec = LASTLOG_STRUCT.pack(1733700000, b"pts/0", b"192.0.2.50")
    (root / "var" / "log" / "lastlog").write_bytes(ll_rec)
    ll_rows = parse_lastlog(root)
    assert len(ll_rows) == 1
    assert ll_rows[0]["uid"] == 0

    # 4. TLS ClientHello SNI & conversation reconstruction
    sni_host = b"c2.example.invalid"
    sni_ext = struct.pack(">HHHBH", 0x0000, len(sni_host) + 5, len(sni_host) + 3, 0, len(sni_host)) + sni_host
    ch_body = b"\x03\x03" + (b"\x11" * 32) + b"\x00" + struct.pack(">HH", 2, 0x1301) + b"\x01\x00" + struct.pack(">H", len(sni_ext)) + sni_ext
    hs = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
    tls_rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
    pcap_tls = tmp_path / "tls.pcap"
    wrpcap(str(pcap_tls), [Ether() / IP(src="10.0.0.5", dst="93.184.216.34") / TCP(sport=50001, dport=443) / Raw(load=tls_rec)])
    net = analyze_pcap(pcap_tls)
    assert len(net["tls"]) == 1
    assert net["tls"][0]["sni"] == "c2.example.invalid"
    assert len(net["conversations"]) == 1


def test_triage_trash_media_and_portable_zip_bundle(tmp_path: Path, monkeypatch) -> None:
    import pytest
    from app.core.app_context import AppContext
    from app.workers.task_manager import BackgroundTaskManager
    from config.app_config import AppConfig

    # Create synthetic home with Trash & Pictures
    fake_home = tmp_path / "fake_home"
    (fake_home / ".local" / "share" / "Trash" / "info").mkdir(parents=True)
    (fake_home / ".local" / "share" / "Trash" / "files").mkdir(parents=True)
    (fake_home / "Pictures").mkdir(parents=True)
    (fake_home / ".local" / "share" / "Trash" / "info" / "secret.txt.trashinfo").write_text(
        "[Trash Info]\nPath=/home/analyst/secret.txt\nDeletionDate=2026-12-10T10:00:00\n", encoding="utf-8"
    )
    (fake_home / ".local" / "share" / "Trash" / "files" / "secret.txt").write_text("deleted data", encoding="utf-8")
    build_synthetic_png_with_trailing(fake_home / "Pictures" / "photo.png")

    sys_info = collect_full_system_info()
    assert "hostname" in sys_info
    trash = collect_trash_files([fake_home])
    assert len(trash) == 1
    assert trash[0]["name"] == "secret.txt"
    media = collect_user_media([fake_home])
    assert len(media) == 1
    assert media[0]["kind"] == "Image"

    # Export portable .zip bundle from Machine A and import on Machine B
    cfg_a = AppConfig(db_path=tmp_path / "a.db")
    db_a = DatabaseManager(cfg_a.db_path)
    db_a.create_case(CaseModel(case_id="WS-A", title="Suspect Linux"))
    ctx_a = AppContext(cfg_a, db_a, BackgroundTaskManager(db_a))
    ctx_a.set_current_case("WS-A")
    ctx_a.triage_cache["system_overview"] = {"system_info": sys_info, "apps": [], "processes": [], "drivers": [], "network_state": [], "trash": trash}
    ctx_a.triage_cache["media"] = media
    db_a.add_finding(FindingModel(case_id="WS-A", module="logs", category="Auth", title="Login", description="ok"))

    zip_path, zip_sha = export_forensic_bundle_zip(ctx_a, tmp_path / "portable.zip")
    assert zip_path.is_file() and len(zip_sha) == 64

    cfg_b = AppConfig(db_path=tmp_path / "b.db")
    db_b = DatabaseManager(cfg_b.db_path)
    db_b.create_case(CaseModel(case_id="WS-B", title="Analyst PC"))
    ctx_b = AppContext(cfg_b, db_b, BackgroundTaskManager(db_b))
    ctx_b.set_current_case("WS-B")
    findings_before = db_b.list_findings("WS-B")
    audit_before = db_b.get_audit_logs()

    def fail_timeline(_events):
        raise RuntimeError("Simulated write failure")

    with monkeypatch.context() as failure:
        failure.setattr(db_b, "add_timeline_events", fail_timeline)
        with pytest.raises(RuntimeError, match="Simulated write failure"):
            import_forensic_bundle_zip(ctx_b, zip_path)
    assert db_b.list_findings("WS-B") == findings_before
    assert db_b.get_audit_logs() == audit_before
    assert db_b.list_analysis_results("WS-B") == []
    assert ctx_b.triage_cache == {}
    res = import_forensic_bundle_zip(ctx_b, zip_path)
    assert res["imported_findings"] == 1
    assert "system_overview" in ctx_b.triage_cache
    assert len(ctx_b.triage_cache["media"]) == 1
    assert ctx_b.triage_cache["media"][0]["_bundle_imported"]
    assert ctx_b.triage_cache["system_overview"]["trash"][0]["_bundle_imported"]
    assert import_forensic_bundle_zip(ctx_b, zip_path)["already_imported"]
    assert len(db_b.list_findings("WS-B")) == 1
