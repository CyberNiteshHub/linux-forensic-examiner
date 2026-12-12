#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"
if [[ "$EUID" -eq 0 && -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
  exec sudo -H -u "$SUDO_USER" -- bash "$PROJECT_DIR/scripts/setup_linux.sh" "$@"
fi
source "$PROJECT_DIR/scripts/linux_env.sh"

# Serialize setup when several launchers share the same home directory.
if command -v flock >/dev/null 2>&1; then
  exec {setup_lock}>"$LFS_INSTALL_HOME/.lfs-setup.lock"
  flock "$setup_lock"
fi
if [[ "${1:-}" == "--if-needed" ]] && setup_is_ready; then
  exit 0
fi

echo "=== Linux Forensic Examiner setup ==="

install_missing_packages() {
  local package
  local -a required=() optional=() install=() missing_required=() missing_optional=()
  local -a elevate=()
  if command -v apt-get >/dev/null 2>&1; then
    required=(python3 python3-venv libegl1 libgl1 libxcb-cursor0 libxkbcommon-x11-0)
    optional=(sleuthkit ewf-tools libimage-exiftool-perl yara tshark pkexec binwalk steghide binutils)
    install=(apt-get install -y)
    is_installed() {
      [[ "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null)" == "install ok installed" ]]
    }
  elif command -v dnf >/dev/null 2>&1; then
    required=(python3 python3-pip mesa-libEGL mesa-libGL xcb-util-cursor libxkbcommon-x11)
    optional=(sleuthkit ewf-tools perl-Image-ExifTool yara wireshark-cli polkit binwalk steghide binutils)
    install=(dnf install -y)
    is_installed() { rpm -q "$1" >/dev/null 2>&1; }
  else
    echo "No apt or dnf found. Using system packages already installed."
    return
  fi

  for package in "${required[@]}"; do
    if ! is_installed "$package"; then missing_required+=("$package"); fi
  done
  for package in "${optional[@]}"; do
    if ! is_installed "$package"; then missing_optional+=("$package"); fi
  done
  if (( ${#missing_required[@]} == 0 && ${#missing_optional[@]} == 0 )); then
    return
  fi
  if [[ "$EUID" -ne 0 ]]; then
    if ! command -v sudo >/dev/null 2>&1; then
      echo "sudo is unavailable. Skipping system packages."
      return
    fi
    elevate=(sudo)
    echo "Installing missing Linux packages may require your sudo password."
    if ! sudo -v; then
      echo "System package installation was skipped. Continuing with Python setup."
      return
    fi
  fi
  if [[ "${install[0]}" == apt-get ]]; then
    "${elevate[@]}" apt-get update || echo "Package index update failed. Trying the existing index."
  fi
  if (( ${#missing_required[@]} )); then
    "${elevate[@]}" "${install[@]}" "${missing_required[@]}" ||
      echo "Some Python or Qt system packages could not be installed. Checking the available environment."
  fi
  if (( ${#missing_optional[@]} )); then
    if ! "${elevate[@]}" "${install[@]}" "${missing_optional[@]}"; then
      # A package absent from this distro must not block the other optional tools.
      for package in "${missing_optional[@]}"; do
        if ! is_installed "$package"; then
          "${elevate[@]}" "${install[@]}" "$package" || echo "Optional package unavailable: $package"
        fi
      done
    fi
  fi
}

install_missing_packages

if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
  echo "Install Python 3.10 or later and open the launcher again." >&2
  exit 1
fi
if [[ ! -x "$VENV_PYTHON" ]] || ! "$VENV_PYTHON" -m pip --version >/dev/null 2>&1; then
  echo "Creating the Python environment at $VENV_DIR"
  python3 -m venv "$VENV_DIR"
fi

"$VENV_PYTHON" -m pip install --no-input -r "$PROJECT_DIR/requirements.txt"
if ! command -v yara >/dev/null 2>&1 && ! "$VENV_PYTHON" -c 'import yara' 2>/dev/null; then
  "$VENV_PYTHON" -m pip install --no-input yara-python || echo "Optional YARA Python module unavailable."
fi
"$VENV_PYTHON" -c 'from PySide6.QtWidgets import QApplication; import pydantic'

stamp_temp="$(mktemp "$VENV_DIR/.lfs-requirements.XXXXXX")"
printf '%s\n' "$REQUIREMENTS_HASH" > "$stamp_temp"
mv -f -- "$stamp_temp" "$SETUP_STAMP"
chmod +x "$PROJECT_DIR/launch.sh" "$PROJECT_DIR/Run_Linux_Forensics_Suite.desktop" "$PROJECT_DIR/scripts/"*.sh ||
  echo "The shared folder did not allow changing launcher permissions."
echo "Setup complete. Open the desktop launcher or run: bash launch.sh"
