"""Module 01: Linux File System Forensics — GUI Page."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)
from PySide6.QtCore import Qt

from app.core.app_context import AppContext
from app.models.forensic_models import FindingModel, Severity, TimelineEventModel
from app.security.forensic_security import safe_extract_dir
from modules.filesystem.fs_service import (
    carve_signatures_from_image,
    detect_linux_block_devices,
    enumerate_directory_tree,
    export_selected_file,
    parse_disk_image_partitions,
    parse_ext4_superblock,
    sleuthkit_deleted_and_fsstat,
)
from ui.components.common_widgets import CardFrame, ForensicTable, PageHeader, export_rows_dialog


class FileSystemPage(QWidget):
    """Disk image partition analysis, mounted/extracted Linux filesystem explorer, and SUID/hidden detection."""

    def __init__(self, ctx: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._entries: list[dict] = []
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(
            PageHeader(
                "Linux File System Forensics",
                "Inspect RAW/DD/E01 disk images (MBR/GPT), detect EXT2/3/4/XFS/Btrfs/FAT32/NTFS, and analyze mounted/extracted Linux trees.",
                badge_text="Read-Only Access",
                badge_type="success",
            )
        )

        # Controls card
        ctrl = CardFrame()
        cl = QVBoxLayout(ctrl)
        cl.setContentsMargins(14, 12, 14, 12)

        row1 = QHBoxLayout()
        self.ed_image = QLineEdit()
        self.ed_image.setPlaceholderText("Disk Image (.dd, .raw, .img, .e01)...")
        btn_img = QPushButton("Select Image...")
        btn_img.clicked.connect(self._browse_image)
        btn_scan_img = QPushButton("Analyze Disk Image")
        btn_scan_img.setObjectName("PrimaryButton")
        btn_scan_img.clicked.connect(self._analyze_image)
        row1.addWidget(QLabel("Disk Image:"), 0)
        row1.addWidget(self.ed_image, 1)
        row1.addWidget(btn_img)
        row1.addWidget(btn_scan_img)
        cl.addLayout(row1)

        row2 = QHBoxLayout()
        self.ed_dir = QLineEdit()
        self.ed_dir.setPlaceholderText("Mounted or Extracted Linux Root Directory (e.g. /mnt/evidence)...")
        btn_dir = QPushButton("Select Directory...")
        btn_dir.clicked.connect(self._browse_dir)
        self.chk_hash = QCheckBox("Compute SHA-256")
        self.chk_hash.setChecked(True)
        btn_home = QPushButton("Scan User Home (~)")
        btn_home.clicked.connect(self._scan_home)
        btn_scan_dir = QPushButton("Scan Filesystem Tree")
        btn_scan_dir.setObjectName("PrimaryButton")
        btn_scan_dir.clicked.connect(self._scan_directory)
        row2.addWidget(QLabel("Root Tree:"), 0)
        row2.addWidget(self.ed_dir, 1)
        row2.addWidget(btn_dir)
        row2.addWidget(btn_home)
        row2.addWidget(self.chk_hash)
        row2.addWidget(btn_scan_dir)
        cl.addLayout(row2)
        layout.addWidget(ctrl)

        self.tabs = QTabWidget()

        # Tab 1: Partitions & Block Devices
        t_part = QWidget()
        tpl = QVBoxLayout(t_part)
        btn_lsblk = QPushButton("Detect Local Linux Block Devices (lsblk)")
        btn_lsblk.clicked.connect(self._detect_block_devices)
        tpl.addWidget(btn_lsblk, 0)
        self.tbl_parts = ForensicTable(["Index", "Scheme", "Type / Name", "Start LBA", "End LBA", "Size (Bytes)", "Filesystem"])
        tpl.addWidget(self.tbl_parts, 1)
        self.txt_img_info = QTextEdit()
        self.txt_img_info.setReadOnly(True)
        self.txt_img_info.setMaximumHeight(130)
        tpl.addWidget(self.txt_img_info)
        self.tabs.addTab(t_part, "Disk & Partitions")

        # Tab 2: File Browser & Directory Tree
        t_files = QWidget()
        tfl = QVBoxLayout(t_files)
        fbar = QHBoxLayout()
        self.ed_filter = QLineEdit()
        self.ed_filter.setPlaceholderText("Filter by filename, path, extension, or SHA-256...")
        self.ed_filter.textChanged.connect(self._apply_file_filter)
        self.chk_only_hidden = QCheckBox("Hidden Only")
        self.chk_only_hidden.toggled.connect(self._apply_file_filter)
        self.chk_only_suid = QCheckBox("SUID/SGID Only")
        self.chk_only_suid.toggled.connect(self._apply_file_filter)
        btn_export_sel = QPushButton("Export Selected File")
        btn_export_sel.clicked.connect(self._export_selected)
        btn_export_csv = QPushButton("Export Table (CSV/JSON)")
        btn_export_csv.clicked.connect(self._export_table)
        fbar.addWidget(self.ed_filter, 1)
        fbar.addWidget(self.chk_only_hidden)
        fbar.addWidget(self.chk_only_suid)
        fbar.addWidget(btn_export_sel)
        fbar.addWidget(btn_export_csv)
        tfl.addLayout(fbar)

        tree_split = QSplitter(Qt.Orientation.Horizontal)
        self.dir_tree = QTreeWidget()
        self.dir_tree.setHeaderLabel("Directory Structure (Click to Filter)")
        self.dir_tree.setMaximumWidth(280)
        self.dir_tree.itemClicked.connect(self._on_tree_clicked)
        tree_split.addWidget(self.dir_tree)

        self.tbl_files = ForensicTable(
            ["Path", "Inode", "Size", "Perms", "UID:GID", "Modified (UTC)", "SUID/SGID", "Hidden", "SHA-256"]
        )
        tree_split.addWidget(self.tbl_files)
        tree_split.setSizes([240, 760])
        tfl.addWidget(tree_split, 1)
        self.tabs.addTab(t_files, "File Explorer & Tree")

        # Tab 3: SUID/SGID & Symlinks
        t_sec = QWidget()
        tsl = QVBoxLayout(t_sec)
        tsl.addWidget(QLabel("SUID / SGID Binaries & Symbolic Links"))
        self.tbl_links = ForensicTable(["Kind", "Path", "Target / Permissions", "UID:GID"])
        tsl.addWidget(self.tbl_links, 1)
        self.tabs.addTab(t_sec, "Privileged & Links")

        # Tab 4: Deleted Files, Carving & EXT4 Journal/Superblock
        t_del = QWidget()
        tdl = QVBoxLayout(t_del)
        del_bar = QHBoxLayout()
        btn_tsk = QPushButton("Enumerate Deleted Files & EXT4 Journal (Image)")
        btn_tsk.clicked.connect(self._run_deleted_and_journal)
        btn_carve = QPushButton("Carve Signatures (JPEG/PNG/PDF)")
        btn_carve.clicked.connect(self._run_carving)
        del_bar.addWidget(btn_tsk)
        del_bar.addWidget(btn_carve)
        del_bar.addStretch()
        tdl.addLayout(del_bar)

        self.tbl_carved = ForensicTable(["Type / Source", "Offset / Line", "Size / Status", "Output / SHA-256"])
        tdl.addWidget(self.tbl_carved, 1)
        self.txt_journal = QTextEdit()
        self.txt_journal.setReadOnly(True)
        self.txt_journal.setMaximumHeight(160)
        self.txt_journal.setPlaceholderText("EXT4 superblock, journal inode, and Sleuth Kit fsstat metadata appear here...")
        tdl.addWidget(self.txt_journal)
        self.tabs.addTab(t_del, "Deleted, Carving & Journal")

        layout.addWidget(self.tabs, 1)

    def _browse_image(self) -> None:
        start_dir = ""
        if Path("/home").is_dir() and Path.home() == Path("/root"):
            start_dir = "/home"
        p, _ = QFileDialog.getOpenFileName(
            self,
            "Select Disk Image",
            start_dir,
            "Disk Images (*.dd *.DD *.raw *.RAW *.img *.IMG *.e01 *.E01 *.ex01 *.Ex01 *.bin *.BIN);;All Files (*)",
        )
        if p:
            self.ed_image.setText(p)

    def _browse_dir(self) -> None:
        p = QFileDialog.getExistingDirectory(self, "Select Linux Root / Mounted Directory")
        if p:
            self.ed_dir.setText(p)

    def _scan_home(self) -> None:
        self.ed_dir.setText(str(Path.home()))
        self._scan_directory()

    def _on_tree_clicked(self, item: QTreeWidgetItem, _col: int) -> None:
        parts = []
        cur = item
        while cur is not None:
            txt = cur.text(0)
            if txt != "/":
                parts.append(txt)
            cur = cur.parent()
        prefix = "/".join(reversed(parts))
        self.ed_filter.setText(prefix)

    def _detect_block_devices(self) -> None:
        devs = detect_linux_block_devices()
        if not devs:
            self.txt_img_info.setPlainText("No Linux block devices detected via 'lsblk' (normal on Windows host or if lsblk is unavailable).")
            return
        self.txt_img_info.setPlainText("Detected Block Devices:\n" + "\n".join(str(d) for d in devs))

    def _analyze_image(self) -> None:
        img = Path(self.ed_image.text().strip())
        if not img.is_file():
            QMessageBox.warning(self, "Invalid Image", "Select a valid disk image file.")
            return
        res = parse_disk_image_partitions(img)
        self.tbl_parts.populate([
            [p["index"], p["scheme"], p["type"], p["start_lba"], p["end_lba"], p["size_bytes"], p["filesystem"]]
            for p in res["partitions"]
        ])
        info_lines = [
            f"Image: {res['image_path']}",
            f"Size: {res['size_bytes']} bytes | Scheme: {res['partition_scheme']}",
        ]
        if res.get("warnings"):
            info_lines.append("Warnings: " + "; ".join(res["warnings"]))
        if res.get("mmls_output"):
            info_lines.append("\n--- Sleuth Kit mmls ---\n" + res["mmls_output"])
        self.txt_img_info.setPlainText("\n".join(info_lines))

        if self.ctx.current_case_id:
            self.ctx.db.record_analysis_result(
                self.ctx.current_case_id,
                "filesystem",
                f"Analyzed disk image {img.name} ({res['partition_scheme']}, {len(res['partitions'])} partitions)",
                res,
                warnings=res.get("warnings"),
            )
            self.ctx.notify_data_updated("filesystem")

    def _scan_directory(self) -> None:
        root = Path(self.ed_dir.text().strip())
        if not root.is_dir():
            QMessageBox.warning(self, "Invalid Directory", "Select a valid directory to scan.")
            return
        do_hash = self.chk_hash.isChecked()
        case_id = self.ctx.current_case_id

        def _work(progress_cb, is_cancelled):
            return enumerate_directory_tree(root, compute_hashes=do_hash, progress_cb=progress_cb, is_cancelled=is_cancelled)

        def _done(res: dict) -> None:
            self._entries = res["entries"]
            self._populate_tree(res["entries"])
            self._apply_file_filter()
            link_rows = [
                ["SUID/SGID", s["rel_path"], s["perms"], f"{s['uid']}:{s['gid']}"]
                for s in res["suid_sgid"]
            ] + [
                ["Symlink", l["path"], l["target"], "-"]
                for l in res["symlinks"]
            ]
            self.tbl_links.populate(link_rows)
            self.tabs.setCurrentIndex(1)

            if case_id:
                self.ctx.db.record_analysis_result(
                    case_id,
                    "filesystem",
                    f"Enumerated {res['total_files']} files from {root}",
                    {"total_files": res["total_files"], "suid_count": len(res["suid_sgid"]), "hidden_count": len(res["hidden_entries"])},
                    warnings=res.get("warnings"),
                )
                for s in res["suid_sgid"][:50]:
                    self.ctx.db.add_finding(
                        FindingModel(
                            case_id=case_id,
                            module="filesystem",
                            category="Privileged Binary",
                            title=f"SUID/SGID file: {s['name']}",
                            description=f"Path {s['rel_path']} has permissions {s['perms']} (UID={s['uid']}, GID={s['gid']}).",
                            severity=Severity.MEDIUM.value,
                            source_ref=s["full_path"],
                            timestamp=s["mtime_utc"],
                        )
                    )
                tl_events = [
                    TimelineEventModel(
                        case_id=case_id,
                        timestamp_utc=e["mtime_utc"],
                        source_module="filesystem",
                        category="File Modified",
                        summary=f"Modified: {e['rel_path']} ({e['size']} bytes)",
                        source_ref=e["full_path"],
                    )
                    for e in res["entries"][:300]
                ]
                self.ctx.db.add_timeline_events(tl_events)
                self.ctx.notify_data_updated("filesystem")

        self.ctx.task_manager.submit(
            module="filesystem",
            title=f"Scan filesystem {root.name}",
            fn=_work,
            case_id=case_id,
            on_finished=_done,
        )

    def _apply_file_filter(self) -> None:
        q = self.ed_filter.text().strip().lower()
        only_h = self.chk_only_hidden.isChecked()
        only_s = self.chk_only_suid.isChecked()
        rows = []
        for e in self._entries:
            if only_h and not e["is_hidden"]:
                continue
            if only_s and not (e["is_suid"] or e["is_sgid"]):
                continue
            if q and q not in e["rel_path"].lower() and q not in e["sha256"].lower():
                continue
            rows.append([
                e["rel_path"],
                e["inode"],
                e["size"],
                e["perms"],
                f"{e['uid']}:{e['gid']}",
                e["mtime_utc"][:19],
                "Yes" if (e["is_suid"] or e["is_sgid"]) else "No",
                "Yes" if e["is_hidden"] else "No",
                e["sha256"],
            ])
        self.tbl_files.populate(rows)

    def _export_selected(self) -> None:
        row = self.tbl_files.currentRow()
        if row < 0:
            return
        rel = self.tbl_files.item(row, 0).text()
        match = next((e for e in self._entries if e["rel_path"] == rel), None)
        if not match:
            return
        case_id = self.ctx.current_case_id or "UNASSIGNED"
        dest_dir = safe_extract_dir(self.ctx.config.extracted_dir, case_id, "filesystem")
        exported = export_selected_file(Path(match["full_path"]), dest_dir)
        QMessageBox.information(self, "Exported", f"File safely copied to isolated directory:\n{exported}")

    def _export_table(self) -> None:
        cols = ["Path", "Inode", "Size", "Perms", "UID:GID", "Modified (UTC)", "SUID/SGID", "Hidden", "SHA-256"]
        rows = [
            [self.tbl_files.item(r, c).text() for c in range(len(cols))]
            for r in range(self.tbl_files.rowCount())
        ]
        export_rows_dialog(self, cols, rows, "filesystem_entries.csv")

    def _populate_tree(self, entries: list[dict]) -> None:
        self.dir_tree.clear()
        nodes: dict[str, QTreeWidgetItem] = {}
        root_item = QTreeWidgetItem(["/"])
        self.dir_tree.addTopLevelItem(root_item)
        for e in entries[:1500]:
            parts = Path(e["rel_path"]).parts
            parent_item = root_item
            acc = ""
            for p in parts[:-1]:
                acc = f"{acc}/{p}" if acc else p
                if acc not in nodes:
                    child = QTreeWidgetItem([p])
                    parent_item.addChild(child)
                    nodes[acc] = child
                parent_item = nodes[acc]
            parent_item.addChild(QTreeWidgetItem([parts[-1]]))
        root_item.setExpanded(True)

    def _run_deleted_and_journal(self) -> None:
        img = Path(self.ed_image.text().strip())
        if not img.is_file():
            QMessageBox.warning(self, "Invalid Image", "Select a disk image file first.")
            return
        parts_res = parse_disk_image_partitions(img)
        offset_sectors = parts_res["partitions"][0]["start_lba"] if parts_res["partitions"] else 0
        sb = parse_ext4_superblock(img, offset_sectors * 512)
        tsk = sleuthkit_deleted_and_fsstat(img, offset_sectors)

        lines = ["--- EXT4 Superblock & Journal Metadata ---"]
        for k, v in sb.items():
            lines.append(f"  {k}: {v}")
        if tsk["warnings"]:
            lines.append("\nWarnings: " + "; ".join(tsk["warnings"]))
        if tsk["fsstat"]:
            lines.append("\n--- Sleuth Kit fsstat ---\n" + tsk["fsstat"])
        self.txt_journal.setPlainText("\n".join(lines))

        self.tbl_carved.populate([
            ["Deleted Inode (fls)", d, "Metadata Only", "Use icat to recover"]
            for d in tsk["deleted_entries"]
        ])

    def _run_carving(self) -> None:
        img = Path(self.ed_image.text().strip())
        if not img.is_file():
            QMessageBox.warning(self, "Invalid Image", "Select a disk image file first.")
            return
        case_id = self.ctx.current_case_id or "UNASSIGNED"
        dest_dir = safe_extract_dir(self.ctx.config.extracted_dir, case_id, "carved")
        carved = carve_signatures_from_image(img, dest_dir)
        self.tbl_carved.populate([
            [f"Carved {c['type']}", c["offset"], f"{c['size_bytes']} B", f"{c['output_path']} ({c['sha256'][:16]}...)"]
            for c in carved
        ])
        QMessageBox.information(self, "Carving Complete", f"Carved {len(carved)} file(s) into:\n{dest_dir}")
