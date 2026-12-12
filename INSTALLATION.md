# INSTALLATION.md — Kali Linux / Ubuntu / Debian / Fedora Setup Guide

## 1. First Launch

Extract the full ZIP on Linux and open `Run_Linux_Forensics_Suite.desktop` from the extracted folder. If your file manager requires approval, mark the file executable or choose **Allow Launching**.

The first launch opens a setup terminal, installs missing Python dependencies into `~/.lfs-venv`, and tries to install missing system packages when `apt` or `dnf` is available. Internet access is needed, and system packages may require your sudo password. Once setup succeeds, the same launcher opens the app directly.

For a terminal launch, enter the extracted project folder and run:

```bash
bash launch.sh
```

Run `bash scripts/setup_linux.sh` when you want to run setup on its own or retry optional packages.

## 2. Optional System Forensic Packages (Kali / Ubuntu / Debian)
Install external forensic engines as needed (the application works with native Python parsers even without them, and clearly reports any missing binaries in **Settings & Tool Manager**):

```bash
sudo apt update
sudo apt install -y \
  sleuthkit \
  ewf-tools \
  libimage-exiftool-perl \
  yara \
  tshark \
  pkexec \
  binwalk \
  steghide \
  testdisk \
  binutils \
  clamav
```

Live Capture can use the Linux password dialog when `dumpcap` needs administrator permission. This requires `pkexec` and an authentication agent in your desktop session. The `tshark` package installs `dumpcap` on Kali.

On the Dashboard, select **Include protected cron files** before **Scan This System** to include Kali's per-user cron spool. If that directory is already readable, the scan reads it directly. If Linux asks for authorization and you cancel, the rest of the scan continues and records which sources were skipped.

Setup installs Volatility 3 in the Python environment. Deep analysis of a Linux RAM dump still requires symbols for the dump's kernel.

To add the optional `zsteg` tool when RubyGems is available:
```bash
sudo gem install zsteg
```

## 3. Verify Environment & Launch
```bash
bash scripts/verify_kali.sh
bash launch.sh
```

## 4. Desktop Launcher (Optional)
Copy `packaging/linux-forensics-suite.desktop` to `~/.local/share/applications/` and update the `Exec=` path to your `launch.sh` location.
