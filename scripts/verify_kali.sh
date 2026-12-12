#!/usr/bin/env bash
set -euo pipefail

echo "=== Kali / Linux VM Verification Script ==="
echo "Distro:"
cat /etc/os-release | grep -E '^(PRETTY_NAME|NAME|VERSION)=' || true
echo "Kernel: $(uname -a)"
echo "Python: $(python3 --version)"
echo "Display: ${DISPLAY:-unset} | Wayland: ${WAYLAND_DISPLAY:-unset}"

if [[ -f "$HOME/.lfs-venv/bin/activate" ]]; then
  source "$HOME/.lfs-venv/bin/activate"
elif [[ -f ".venv/bin/activate" ]]; then
  source ".venv/bin/activate"
fi

echo ""
echo "--- Checking External Forensic Tools ---"
python3 scripts/inspect_linux_env.py

echo ""
echo "--- Running Full Pytest Suite ---"
python3 -m pytest -v

echo ""
echo "--- Launching GUI Headless Check ---"
python3 main.py --headless-check
echo "Kali Linux verification complete!"
