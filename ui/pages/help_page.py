"""Investigator guide and project credits."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QSize, Qt, QUrl
from PySide6.QtGui import QDesktopServices, QIcon
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QTextBrowser, QVBoxLayout, QWidget

from config.app_config import APP_NAME, ASSETS_DIR
from ui.components.common_widgets import CardFrame, PageHeader


SOCIAL_ICONS_DIR = ASSETS_DIR / "social"


class HelpPage(QWidget):
    """Built-in workstation guide and creator profiles."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._github_button: QPushButton | None = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)

        layout.addWidget(PageHeader("Help & About", APP_NAME))

        credit = CardFrame()
        credit_layout = QVBoxLayout(credit)
        credit_layout.setContentsMargins(16, 14, 16, 14)
        credit_layout.setSpacing(8)

        creator = QLabel("Created by Nitesh Verma")
        creator.setObjectName("SectionHeader")
        credit_layout.addWidget(creator)

        intro = QLabel(
            f"Nitesh Verma built {APP_NAME} to help investigators examine Linux systems, "
            "correlate forensic artifacts, and document their findings."
        )
        intro.setWordWrap(True)
        credit_layout.addWidget(intro)

        profiles = QHBoxLayout()
        profiles.setSpacing(8)
        for platform, url, icon_file in (
            ("Instagram", "https://www.instagram.com/cybernitesh/", "instagram.svg"),
            ("LinkedIn", "https://www.linkedin.com/in/nitesh-verma-4ba443363", "linkedin.png"),
            ("GitHub", "https://github.com/CyberNiteshHub", None),
        ):
            button = QPushButton(platform)
            button.setIconSize(QSize(20, 20))
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            if icon_file:
                button.setIcon(QIcon(str(SOCIAL_ICONS_DIR / icon_file)))
            else:
                self._github_button = button
                self._update_github_icon()
            button.setAccessibleName(f"Nitesh Verma on {platform}")
            button.setToolTip(url)
            button.clicked.connect(
                lambda _checked=False, profile_url=url: QDesktopServices.openUrl(QUrl(profile_url))
            )
            profiles.addWidget(button)
        profiles.addStretch()
        credit_layout.addLayout(profiles)
        layout.addWidget(credit)

        browser = QTextBrowser()
        browser.setHtml(
            """
            <h2>Start an investigation</h2>
            <p>On Linux, open <code>Run_Linux_Forensics_Suite.desktop</code> in the extracted project
            folder, or run <code>bash launch.sh</code> from a terminal in that folder.
            First launch installs missing dependencies and may ask for your sudo password.
            The app opens an investigation workspace automatically.</p>
            <ol>
              <li>For a <b>live system</b>, choose <b>Scan This System</b> on <i>Dashboard</i>.
              Wait for the completion summary, then open the relevant pages to inspect the results.
              The scan examines the Linux system running the app. It samples up to six discovered
              browser profiles and up to 500 user media and document files.</li>
              <li>For <b>collected evidence</b>, open the relevant module and browse to the file
              or folder. Use the manual scan action for that input.</li>
              <li>For a <b>saved investigation bundle</b>, use <b>Open Bundle (.zip)</b> on Dashboard or
              <b>Open / Import Bundle (.zip)</b> in <i>Report Generator</i>.
              Import adds findings and timeline records alongside any results already in the workspace.</li>
            </ol>

            <h2>Choose the right analysis</h2>
            <ul>
              <li>In <b>Log Analysis</b>, use <b>Auto-Scan System Logs</b> for the current system,
              <b>Load Live System Journal</b> for systemd events, or <b>Scan Selected File / Folder</b>
              after browsing to collected logs. Supported sources include auth.log, syslog, kern.log,
              ufw.log, and rotated .gz files.</li>
              <li>In <b>Browser Activity</b>, browse to a collected browser folder and choose <b>Discover Profiles</b>,
              then <b>Analyze Selected Profile</b> or <b>Analyze All Browsers</b>.</li>
              <li>In <b>User Activity</b>, browse to a Linux root or home folder and select
              <b>Analyze User Activity</b>. For collected USB logs, select the file or folder on
              <i>USB &amp; External Devices</i> and choose <b>Analyze USB Artifacts</b>.</li>
              <li>In <b>Memory Analysis</b>, <b>Scan Live System RAM</b> reads live process, kernel, and
              memory information. For a saved dump, use <b>Browse RAM File...</b> and
              <b>Inspect Memory Dump</b>. Deeper analysis needs Volatility 3 and
              symbols matching the dump's kernel. Use <b>Check Volatility &amp; Symbols</b> before
              <b>Run Volatility 3</b>.</li>
              <li>In <b>Network Analysis</b>, use <b>Browse PCAP...</b> for a saved PCAP or PCAPNG,
              and <b>Analyze PCAP</b>. Use <b>Live Capture (10s)</b> on an authorized network.
              If permission is needed, approve the Linux authorization dialog.
              This uses Wireshark's <code>dumpcap</code> and a desktop Polkit authentication agent.</li>
              <li>In <b>File &amp; Metadata</b>, use <b>Inspect File</b> on a selected file or
              <b>Find Duplicates</b> on a selected folder. File inspection covers signatures, extension
              mismatches, hashes, entropy, EXIF/GPS, and PDF or DOCX metadata.</li>
              <li>Use <b>Steganography</b> to check PNG, BMP, and JPEG structure, embedded text,
              least significant bits, and appended data. Steghide, zsteg, and Binwalk add checks when installed.</li>
              <li>Use <b>Malware Investigation</b> for ELF header and section analysis, strings and
              indicators, and YARA checks. The staging scan checks locations such as
              <code>/tmp</code>, <code>/dev/shm</code>, and <code>/etc/ld.so.preload</code>.</li>
              <li>To <b>recover files from Trash</b>, open <i>System, Apps &amp; Drivers</i>, select items in
              <i>Trash / Deleted Files</i>, then choose <b>Recover Selected Deleted File</b>
              to copy items that are still present in Trash.</li>
            </ul>

            <h2>Review and export results</h2>
            <ol>
              <li>Open <i>Timeline &amp; Correlation</i> to filter recorded events and inspect their
              sources. Use <b>Save Marker / Note</b> to annotate a selected event.</li>
              <li>Use the export button in the analysis module when you need its detailed tables.
              In <i>Report Generator</i>, choose modules and use <b>Preview Report</b> to inspect a
              sample. The combined PDF and HTML exports include saved scan details, findings, and
              timeline events for the selected modules.</li>
              <li>Select PDF, HTML, CSV, or JSON and choose <b>Export Report</b>.
              Confirm the case and investigator details, choose a destination, and record the
              displayed SHA-256 if you need to verify the file later.</li>
              <li>Use <b>Export Portable Bundle (.zip)</b> to save reports and reusable workspace
              data. Keep original evidence separately. A bundle may contain file paths and metadata
              that refer to originals stored elsewhere.</li>
            </ol>

            <h2>Troubleshooting and evidence handling</h2>
            <ul>
              <li>For missing dependencies, open <i>Settings &amp; Tool Manager</i> and choose
              <b>Recheck All Dependencies</b>. If analysis is empty or partial, check the selected
              input, available artifacts, and read permissions.</li>
              <li>Keep original evidence read-only and save reports and extracted artifacts separately.</li>
              <li>Verify shell history entries against logs or other artifacts before concluding that a command ran successfully.</li>
              <li>Use timestamps and source references together when evaluating relationships between events.</li>
              <li>The AI Assistant offers offline summaries and asks for consent before querying a configured model endpoint.</li>
            </ul>
            """
        )
        layout.addWidget(browser, 1)

    def changeEvent(self, event: QEvent) -> None:
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange:
            self._update_github_icon()

    def _update_github_icon(self) -> None:
        if self._github_button is not None:
            dark_background = self.palette().window().color().lightness() < 128
            variant = "white" if dark_background else "black"
            self._github_button.setIcon(QIcon(str(SOCIAL_ICONS_DIR / f"github-{variant}.svg")))
