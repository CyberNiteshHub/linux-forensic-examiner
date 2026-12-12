#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
chmod +x "$PROJECT_DIR/launch.sh" "$PROJECT_DIR/Run_Linux_Forensics_Suite.desktop"

DESKTOP_DIR="${XDG_DESKTOP_DIR:-$HOME/Desktop}"
APPS_DIR="$HOME/.local/share/applications"
mkdir -p "$DESKTOP_DIR" "$APPS_DIR"

write_desktop() {
  local target="$1"
  cat > "$target" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=Linux Forensic Examiner
Comment=Launch Linux Digital Forensics Investigation Workstation
Exec=bash launch.sh --desktop
Path=$PROJECT_DIR
Icon=utilities-system-monitor
Terminal=false
Categories=Security;System;Utility;
StartupNotify=true
EOF
  chmod +x "$target"
  if command -v gio >/dev/null 2>&1; then
    gio set "$target" metadata::trusted true 2>/dev/null || true
  fi
}

write_desktop "$DESKTOP_DIR/Linux_Forensics_Suite.desktop"
write_desktop "$APPS_DIR/linux-forensics-suite.desktop"

echo "Desktop & Menu shortcuts installed:"
echo "  - $DESKTOP_DIR/Linux_Forensics_Suite.desktop"
echo "  - $APPS_DIR/linux-forensics-suite.desktop"
