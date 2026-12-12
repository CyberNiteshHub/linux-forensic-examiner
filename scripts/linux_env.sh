# Shared environment paths and readiness check for setup and launch.
LFS_INSTALL_HOME="$HOME"
if [[ "$EUID" -eq 0 && -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
  sudo_user_entry="$(getent passwd "$SUDO_USER")"
  IFS=: read -r _ _ _ _ _ LFS_INSTALL_HOME _ <<< "$sudo_user_entry"
fi

VENV_DIR="$LFS_INSTALL_HOME/.lfs-venv"
VENV_PYTHON="$VENV_DIR/bin/python"
SETUP_STAMP="$VENV_DIR/.lfs-requirements"
read -r REQUIREMENTS_HASH _ < <(sha256sum < "$PROJECT_DIR/requirements.txt")

setup_is_ready() {
  [[ -x "$VENV_PYTHON" && -f "$SETUP_STAMP" && "$(< "$SETUP_STAMP")" == "$REQUIREMENTS_HASH" ]]
}
