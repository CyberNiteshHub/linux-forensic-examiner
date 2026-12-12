"""Choose report destinations and open files in the desktop user's session."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

from PySide6.QtCore import QStandardPaths, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QApplication, QMessageBox


class _DesktopUser(NamedTuple):
    name: str
    uid: int
    home: Path


def _running_as_linux_root() -> bool:
    return sys.platform == "linux" and os.geteuid() == 0


def _desktop_user() -> _DesktopUser | None:
    import pwd

    for key in ("SUDO_UID", "PKEXEC_UID"):
        value = os.environ.get(key, "")
        if value.isdecimal():
            try:
                account = pwd.getpwuid(int(value))
            except (KeyError, OverflowError):
                continue
            if account.pw_uid:
                return _DesktopUser(account.pw_name, account.pw_uid, Path(account.pw_dir))

    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        path = Path(runtime)
        try:
            uid = path.stat().st_uid
            if uid and path == Path(f"/run/user/{uid}"):
                account = pwd.getpwuid(uid)
                return _DesktopUser(account.pw_name, uid, Path(account.pw_dir))
        except (KeyError, OSError):
            pass
    return None


def report_save_directory(fallback: Path | None = None) -> Path:
    """Prefer a desktop folder that the viewer can reach."""
    if _running_as_linux_root():
        user = _desktop_user()
        if user:
            for candidate in (user.home / "Desktop", user.home / "Documents", user.home):
                if candidate.is_dir():
                    return candidate
    else:
        desktop = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DesktopLocation)
        if desktop and Path(desktop).is_dir():
            return Path(desktop)
    return fallback if fallback is not None else Path.cwd()


def _viewer_environment() -> dict[str, str]:
    env = os.environ.copy()
    for variable in (
        "LD_LIBRARY_PATH", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH",
        "QML2_IMPORT_PATH", "QML_IMPORT_PATH", "PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV",
    ):
        env.pop(variable, None)
    return env


def _open_for_desktop_user(path: Path, env: dict[str, str]) -> None:
    user = _desktop_user()
    if user is None:
        raise OSError("Open the app from your regular desktop session to open this file.")

    runuser = next(
        (system_path for system_path in ("/usr/sbin/runuser", "/usr/bin/runuser") if os.access(system_path, os.X_OK)),
        None,
    )
    if runuser is None:
        raise OSError("The desktop viewer cannot be started under your regular user.")
    prefix = [runuser, "-u", user.name, "--"]
    check = subprocess.run(
        [*prefix, "/usr/bin/test", "-x" if path.is_dir() else "-r", str(path)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True, cwd=user.home, timeout=3,
    )
    if check.returncode:
        raise OSError("Your desktop user cannot access this location. Export to your Desktop or another folder you can read.")
    runtime = Path(f"/run/user/{user.uid}")
    env.pop("XDG_RUNTIME_DIR", None)
    env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    if runtime.is_dir() and runtime.stat().st_uid == user.uid:
        env["XDG_RUNTIME_DIR"] = str(runtime)
        if (runtime / "bus").is_socket():
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={runtime / 'bus'}"
    authority = Path(env["XAUTHORITY"]) if env.get("XAUTHORITY") else None
    if authority is None or any(authority.is_relative_to(base) for base in (Path("/root"), Path("/run/user/0"))):
        env.pop("XAUTHORITY", None)
        if (user.home / ".Xauthority").is_file():
            env["XAUTHORITY"] = str(user.home / ".Xauthority")
    _start_viewer([*prefix, "/usr/bin/xdg-open", str(path)], env, cwd=user.home)


def _start_viewer(command: list[str], env: dict[str, str], *, cwd: Path | None = None) -> None:
    subprocess.Popen(
        command, env=env, cwd=cwd, start_new_session=True, close_fds=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def open_file_detached(path: Path) -> None:
    target = path.absolute()
    try:
        if not target.exists():
            raise FileNotFoundError("The saved file or folder could not be found.")
        if sys.platform.startswith("win"):
            os.startfile(str(target))  # type: ignore[attr-defined]
        elif _running_as_linux_root():
            _open_for_desktop_user(target, _viewer_environment())
        else:
            viewer = "open" if sys.platform == "darwin" else "xdg-open"
            try:
                _start_viewer([viewer, str(target)], _viewer_environment())
            except OSError:
                if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(target))):
                    raise
    except (OSError, subprocess.TimeoutExpired) as error:
        QMessageBox.warning(QApplication.activeWindow(), "Could Not Open File", f"{error}\n\n{target}")
