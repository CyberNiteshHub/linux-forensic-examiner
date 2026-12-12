#!/usr/bin/env bash
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"
source "$PROJECT_DIR/scripts/linux_env.sh"

launch_mode="${1:-}"
if [[ "$launch_mode" == "--desktop" || "$launch_mode" == "--desktop-bootstrap" ]]; then
  shift
fi

if ! setup_is_ready; then
  if [[ "$launch_mode" == "--desktop" ]]; then
    terminal_command=(bash "$PROJECT_DIR/launch.sh" --desktop-bootstrap "$@")
    if command -v xfce4-terminal >/dev/null 2>&1; then
      exec xfce4-terminal --disable-server --execute "${terminal_command[@]}"
    elif command -v gnome-terminal >/dev/null 2>&1; then
      exec gnome-terminal -- "${terminal_command[@]}"
    elif command -v konsole >/dev/null 2>&1; then
      exec konsole -e "${terminal_command[@]}"
    elif command -v x-terminal-emulator >/dev/null 2>&1; then
      exec x-terminal-emulator -e "${terminal_command[@]}"
    elif command -v xterm >/dev/null 2>&1; then
      exec xterm -e "${terminal_command[@]}"
    fi
    message="Open a terminal in the extracted project folder and run: bash launch.sh"
    if command -v zenity >/dev/null 2>&1; then
      zenity --error --text="$message" || true
    elif command -v kdialog >/dev/null 2>&1; then
      kdialog --error "$message" || true
    fi
    printf '%s\n' "$message" >&2
    exit 1
  fi

  if ! bash "$PROJECT_DIR/scripts/setup_linux.sh" --if-needed; then
    printf '\nSetup could not finish. Fix the error above and open the launcher again.\n' >&2
    if [[ "$launch_mode" == "--desktop-bootstrap" ]]; then
      read -r -p "Press Enter to close this window." || true
    fi
    exit 1
  fi
fi

# Keep command-line integrations such as Volatility on the application's PATH.
export PATH="$VENV_DIR/bin:$PATH"
if [[ "$launch_mode" == "--desktop-bootstrap" ]]; then
  nohup "$VENV_PYTHON" "$PROJECT_DIR/main.py" "$@" </dev/null >"$VENV_DIR/launch.log" 2>&1 &
  exit 0
fi
exec "$VENV_PYTHON" "$PROJECT_DIR/main.py" "$@"
