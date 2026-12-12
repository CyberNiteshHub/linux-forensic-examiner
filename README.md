<p align="center"><img src="assets/logo.png" alt="Linux Forensic Examiner logo" width="120"></p>

<h1 align="center">Linux Forensic Examiner</h1>

<p align="center">A desktop workstation for Linux digital forensics and incident investigation.</p>

<p align="center"><a href="https://github.com/CyberNiteshHub/linux-forensic-examiner/releases/latest"><strong>Official download</strong></a> · <a href="INSTALLATION.md">Installation guide</a> · <a href="LICENSE">MIT license</a></p>

![Investigation Dashboard showing sample findings and a timeline](docs/screenshots/dashboard.png)

*Screenshots use synthetic investigation data.*

## What it does

| Area | Capabilities |
| --- | --- |
| System and activity | Review installed software, processes, drivers, startup artifacts, system logs, login sessions, shell history, browser artifacts, and USB records. |
| Network and memory | Inspect PCAP/PCAPNG files, capture live traffic on an authorized interface, review Linux memory artifacts, and run Volatility 3 when the dump and matching symbols are available. |
| Files and malware | Inspect metadata and hashes, find duplicate files, check for embedded data, and review static executable indicators or YARA results. |
| Timeline and reporting | Correlate saved events, generate PDF, HTML, CSV, or JSON reports, and export or import portable investigation bundles. |
| Investigation assistant | Search saved findings and timeline records offline. A configured LLM endpoint is optional and requires explicit consent before sending case context. |

## Install and launch

1. Download `linux-forensic-examiner-source.zip` from the official [GitHub Releases](https://github.com/CyberNiteshHub/linux-forensic-examiner/releases) page and extract it on Linux.
2. Open `Run_Linux_Forensics_Suite.desktop`. If the file manager asks, choose **Allow Launching** or mark the launcher executable.
3. Keep the setup terminal open on first launch. The installer needs internet access and may request authorization for system packages. Later launches reuse the installed environment.

### Download and launch from the terminal

With `curl` and `unzip` installed, run these commands as your regular user:

```bash
cd "$HOME" &&
curl --fail --location --output linux-forensic-examiner-source.zip \
  https://github.com/CyberNiteshHub/linux-forensic-examiner/releases/latest/download/linux-forensic-examiner-source.zip &&
unzip linux-forensic-examiner-source.zip &&
cd linux-forensic-examiner &&
bash launch.sh
```

On first launch, the launcher installs missing dependencies and opens the app. It may ask for your `sudo` password to install system packages. To open the app again, run:

```bash
cd "$HOME/linux-forensic-examiner" && bash launch.sh
```

If you downloaded and extracted the ZIP manually, run `bash launch.sh` from the extracted project folder.

Run the app as your regular desktop user. Optional protected cron reads and live packet capture can request authorization through the Linux desktop when required. See the [installation guide](INSTALLATION.md) for optional tools and troubleshooting.

## Screenshots

| Log analysis | PDF cover |
| --- | --- |
| ![Log analysis with synthetic authentication events and source details](docs/screenshots/log-analysis.png) | ![First page of a synthetic forensic PDF report with case details and contents](docs/screenshots/report-cover.png) |

## Scope and limits

- Each app launch starts a fresh workspace. **Report History** can display reports from earlier sessions.
- The default PCAP parser analyzes up to 5,000 packets and flags captures that exceed the limit.
- Protected files, optional tools, and kernel symbols affect what a scan can collect. Review the warnings and source references before drawing conclusions.
- Use the tool on systems and evidence you are authorized to examine. Local databases, reports, and recovered material may contain sensitive case data.

## Development

The app uses Python, PySide6, SQLite, and ReportLab. Application code lives in `app/`, module code in `modules/`, and desktop UI code in `ui/`.

```bash
python -m pip install -r requirements.txt
QT_QPA_PLATFORM=offscreen python -m pytest -q
python scripts/build_release.py
```

The release builder creates `dist/linux-forensic-examiner-source.zip` from an explicit source allowlist. Local databases, reports, evidence, logs, and caches stay outside the archive.

## Author and license

Originally created by **Nitesh Verma** ([CyberNiteshHub](https://github.com/CyberNiteshHub)). Copyright © 2026 Nitesh Verma. Distributed under the [MIT License](LICENSE).
