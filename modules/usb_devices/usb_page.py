"""Module 06: USB & External Device Forensics — GUI Page."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.core.app_context import AppContext
from app.models.forensic_models import FindingModel, Severity
from modules.usb_devices.usb_service import detect_live_usb_devices, parse_usb_artifacts
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader, export_multi_section_report


USB_COLS = [
    "Device Name",
    "Vendor ID",
    "Product ID",
    "Serial Number",
    "Manufacturer",
    "Filesystem",
    "UUID",
    "Mount Point",
    "Available Timestamps",
    "Evidence Source",
    "Confidence / Limitations",
]


class UsbDevicesPage(QWidget):
    """USB and external storage device forensics."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._rows: list[dict] = []
        self._scan_source = ""
        self._build_ui()
        self.ctx.data_updated.connect(self._on_external_update)
        self._on_external_update("full_triage")

    def _on_external_update(self, source: str) -> None:
        if source in ("bundle_import", "full_triage") and "usb" in self.ctx.triage_cache:
            rows = self.ctx.triage_cache["usb"]
            if isinstance(rows, list):
                self._scan_source = "Imported bundle" if source == "bundle_import" else "Dashboard scan or loaded bundle"
                self._rows = rows
                self.tbl.populate([
                    [
                        r["device_name"],
                        r["vendor_id"],
                        r["product_id"],
                        r["serial"],
                        r["manufacturer"],
                        r["filesystem"],
                        r["uuid"],
                        r["mount_point"],
                        r["timestamps"],
                        r["source"],
                        r["confidence"],
                    ]
                    for r in rows
                ])

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(
            PageHeader(
                "USB & External Devices",
                "Extract USB vendor/product IDs, serial numbers, filesystems, UUIDs, and mount history from Linux logs & live devices.",
                badge_text="No Fabricated Timestamps",
                badge_type="success",
            )
        )

        ctrl = CardFrame()
        cl = QHBoxLayout(ctrl)
        cl.setContentsMargins(14, 10, 14, 10)
        self.ed_path = QLineEdit()
        self.ed_path.setPlaceholderText("Linux root directory, /var/log, or specific kern.log / syslog file...")
        btn_dir = QPushButton("Browse Dir...")
        btn_dir.clicked.connect(self._browse_dir)
        btn_file = QPushButton("Browse File...")
        btn_file.clicked.connect(self._browse_file)
        btn_scan = QPushButton("Analyze USB Artifacts")
        btn_scan.setObjectName("PrimaryButton")
        btn_scan.clicked.connect(self._scan)
        btn_auto = QPushButton("Auto-Detect System USB")
        btn_auto.setObjectName("AutoButton")
        btn_auto.clicked.connect(self._auto_detect)
        btn_live = QPushButton("Detect Live USB (lsblk)")
        btn_live.clicked.connect(self._scan_live)
        btn_export = QPushButton("Export Report (PDF / HTML / CSV / JSON)")
        btn_export.clicked.connect(self._export)

        cl.addWidget(QLabel("Source:"))
        cl.addWidget(self.ed_path, 1)
        cl.addWidget(btn_dir)
        cl.addWidget(btn_file)
        cl.addWidget(btn_auto)
        cl.addWidget(btn_scan)
        cl.addWidget(btn_live)
        cl.addWidget(btn_export)
        layout.addWidget(ctrl)

        self.tbl = ForensicTable(USB_COLS)
        layout.addWidget(self.tbl, 1)

    def _browse_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Select Linux Root or Log Directory")
        if d:
            self.ed_path.setText(d)

    def _browse_file(self) -> None:
        f, _ = QFileDialog.getOpenFileName(self, "Select Kernel / Syslog File")
        if f:
            self.ed_path.setText(f)

    def _scan(self) -> None:
        p = Path(self.ed_path.text().strip())
        if not p.exists():
            QMessageBox.warning(self, "Invalid Path", "Select an existing file or directory.")
            return
        rows = parse_usb_artifacts(p)
        self._populate(rows, str(p))

    def _scan_live(self) -> None:
        rows = detect_live_usb_devices()
        self._populate(rows, "live:sysfs+lsblk")
        if not rows:
            QMessageBox.information(self, "Live USB", "No live USB devices reported on this host.")

    def _auto_detect(self) -> None:
        combined: list[dict] = []
        if Path("/var/log").is_dir():
            self.ed_path.setText("/var/log")
            combined.extend(parse_usb_artifacts(Path("/var/log")))
        combined.extend(detect_live_usb_devices())
        self._populate(combined, "auto:/var/log+lsblk")
        if not combined:
            QMessageBox.information(self, "Auto-Detect USB", "No USB log artifacts or live USB block devices found.")

    def _populate(self, rows: list[dict], source_label: str) -> None:
        self._rows = rows
        self._scan_source = source_label
        self.tbl.populate([
            [
                r["device_name"],
                r["vendor_id"],
                r["product_id"],
                r["serial"],
                r["manufacturer"],
                r["filesystem"],
                r["uuid"],
                r["mount_point"],
                r["timestamps"],
                r["source"],
                r["confidence"],
            ]
            for r in rows
        ])
        if self.ctx.current_case_id:
            self.ctx.db.record_analysis_result(
                self.ctx.current_case_id,
                "usb_devices",
                f"Identified {len(rows)} USB device record(s) from {source_label}",
                rows,
            )
            for r in rows[:30]:
                self.ctx.db.add_finding(
                    FindingModel(
                        case_id=self.ctx.current_case_id,
                        module="usb_devices",
                        category="USB Device",
                        title=f"USB: {r['device_name']} ({r['vendor_id']}:{r['product_id']})",
                        description=f"Serial={r['serial'] or 'N/A'}, Manufacturer={r['manufacturer'] or 'N/A'}, Source={r['source']}",
                        severity=Severity.INFO.value,
                        source_ref=r["source"],
                        timestamp=r["timestamps"],
                    )
                )
            self.ctx.notify_data_updated("usb_devices")

    def _export(self) -> None:
        kpis = [("USB Devices / Records", self.tbl.rowCount())]
        sections = [("usb", "USB & External Devices", self.tbl)]
        export_multi_section_report(
            self,
            "USB & External Device Forensics Report",
            f"Scan source: {self._scan_source or 'No USB scan has been run'}",
            kpis,
            sections,
            "linux_usb_forensics_report",
        )
