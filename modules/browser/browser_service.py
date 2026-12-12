"""Module 03: Linux Browser Forensics — Service & SQLite Profile Parsers."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _webkit_to_iso(micros: int | None) -> str:
    if not micros or micros <= 0:
        return ""
    try:
        return (WEBKIT_EPOCH + timedelta(microseconds=int(micros))).isoformat()
    except (OverflowError, ValueError):
        return ""


def _prtime_to_iso(micros: int | None) -> str:
    if not micros or micros <= 0:
        return ""
    try:
        return (UNIX_EPOCH + timedelta(microseconds=int(micros))).isoformat()
    except (OverflowError, ValueError):
        return ""


def _safe_sqlite_copy(db_path: Path, tmp_dir: Path) -> sqlite3.Connection:
    """Copy SQLite database (plus -wal/-shm if present) read-only so original browser profile is untouched."""
    snap = tmp_dir / db_path.name
    shutil.copy2(db_path, snap)
    for suffix in ("-wal", "-shm"):
        sidecar = db_path.with_name(db_path.name + suffix)
        if sidecar.is_file():
            shutil.copy2(sidecar, tmp_dir / sidecar.name)
    conn = sqlite3.connect(f"file:{snap}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def discover_browser_profiles(search_root: Path, _depth: int = 0) -> list[dict[str, str]]:
    """Discover Firefox and Chromium-based browser profiles under a Linux home, /home, or root directory."""
    profiles: list[dict[str, str]] = []
    seen: set[str] = set()

    def _add(browser: str, prof_name: str, prof_path: Path) -> None:
        key = str(prof_path)
        if key not in seen:
            seen.add(key)
            profiles.append({"browser": browser, "profile": prof_name, "path": key})

    candidates = [
        ("Firefox", search_root / ".mozilla" / "firefox"),
        ("Firefox", search_root / ".config" / "mozilla" / "firefox"),
        ("Firefox (Snap)", search_root / "snap" / "firefox" / "common" / ".mozilla" / "firefox"),
        ("Firefox (Flatpak)", search_root / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox"),
        ("Google Chrome", search_root / ".config" / "google-chrome"),
        ("Google Chrome (Beta)", search_root / ".config" / "google-chrome-beta"),
        ("Google Chrome (Flatpak)", search_root / ".var" / "app" / "com.google.Chrome" / "config" / "google-chrome"),
        ("Chromium", search_root / ".config" / "chromium"),
        ("Chromium (Snap)", search_root / "snap" / "chromium" / "common" / "chromium"),
        ("Brave", search_root / ".config" / "BraveSoftware" / "Brave-Browser"),
        ("Microsoft Edge", search_root / ".config" / "microsoft-edge"),
        ("Opera", search_root / ".config" / "opera"),
    ]

    if _depth == 0:
        # Handle / (root filesystem) -> /home/*
        home_sub = search_root / "home"
        if home_sub.is_dir():
            for user_dir in home_sub.iterdir():
                if user_dir.is_dir():
                    for p in discover_browser_profiles(user_dir, _depth=1):
                        _add(p["browser"], f"{user_dir.name}/{p['profile']}", Path(p["path"]))
        # Handle /home passed directly -> iterate /home/<user>
        if search_root.name == "home" and search_root.is_dir():
            for user_dir in search_root.iterdir():
                if user_dir.is_dir():
                    for p in discover_browser_profiles(user_dir, _depth=1):
                        _add(p["browser"], f"{user_dir.name}/{p['profile']}", Path(p["path"]))

    for browser, base in candidates:
        if not base.is_dir():
            continue
        if browser.startswith("Firefox"):
            for p in base.iterdir():
                if p.is_dir() and ((p / "places.sqlite").is_file() or (p / "cookies.sqlite").is_file()):
                    _add(browser, p.name, p)
        else:
            for p in base.iterdir():
                if p.is_dir() and any((p / f).is_file() for f in ("History", "Bookmarks", "Cookies", "Preferences")):
                    _add(browser, p.name, p)

    # Direct profile folder passed
    if (search_root / "places.sqlite").is_file():
        _add("Firefox", search_root.name, search_root)
    if (search_root / "History").is_file():
        _add("Chromium-based", search_root.name, search_root)

    return profiles


def _is_suspicious_url(url: str) -> str:
    if re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", url):
        return "Direct IP address URL"
    if ".onion/" in url.lower():
        return "Tor hidden service (.onion) URL"
    if re.search(r"\.(sh|elf|bin|py|exe|dll)(\?|$)", url.lower()) and url.lower().startswith("http://"):
        return "Executable download over unencrypted HTTP"
    return ""


def analyze_browser_profile(profile_path: Path, browser_hint: str = "") -> dict[str, Any]:
    """Extract history, downloads, cookies (metadata only), bookmarks, and extensions from a browser profile."""
    history: list[dict[str, Any]] = []
    downloads: list[dict[str, Any]] = []
    cookies: list[dict[str, Any]] = []
    bookmarks: list[dict[str, Any]] = []
    extensions: list[dict[str, Any]] = []
    integrity: list[dict[str, str]] = []
    warnings: list[str] = []

    with tempfile.TemporaryDirectory() as td:
        tmp_dir = Path(td)

        # Firefox (places.sqlite, cookies.sqlite, extensions.json)
        places = profile_path / "places.sqlite"
        if places.is_file():
            try:
                conn = _safe_sqlite_copy(places, tmp_dir)
                chk = conn.execute("PRAGMA integrity_check").fetchone()[0]
                integrity.append({"db": "places.sqlite", "status": str(chk)})

                for row in conn.execute(
                    """
                    SELECT p.url, p.title, p.visit_count, v.visit_date
                    FROM moz_places p
                    LEFT JOIN moz_historyvisits v ON p.id = v.place_id
                    ORDER BY v.visit_date DESC LIMIT 2000
                    """
                ):
                    ts = _prtime_to_iso(row["visit_date"])
                    url = row["url"] or ""
                    history.append({
                        "browser": browser_hint or "Firefox",
                        "url": url,
                        "title": row["title"] or "",
                        "visit_count": row["visit_count"] or 0,
                        "visit_time_utc": ts,
                        "suspicious": _is_suspicious_url(url),
                    })

                for row in conn.execute(
                    """
                    SELECT p.url, p.title, b.dateAdded
                    FROM moz_bookmarks b
                    JOIN moz_places p ON b.fk = p.id
                    LIMIT 1000
                    """
                ):
                    bookmarks.append({
                        "browser": browser_hint or "Firefox",
                        "title": row["title"] or "",
                        "url": row["url"] or "",
                        "added_utc": _prtime_to_iso(row["dateAdded"]),
                    })
                conn.close()
            except sqlite3.Error as exc:
                warnings.append(f"Firefox places.sqlite error: {exc}")

        ff_cookies = profile_path / "cookies.sqlite"
        if ff_cookies.is_file():
            try:
                conn = _safe_sqlite_copy(ff_cookies, tmp_dir)
                chk = conn.execute("PRAGMA integrity_check").fetchone()[0]
                integrity.append({"db": "cookies.sqlite", "status": str(chk)})
                for row in conn.execute("SELECT host, name, path, expiry, isSecure, isHttpOnly FROM moz_cookies LIMIT 2000"):
                    cookies.append({
                        "browser": browser_hint or "Firefox",
                        "host": row["host"],
                        "name": row["name"],
                        "path": row["path"],
                        "secure": bool(row["isSecure"]),
                        "httponly": bool(row["isHttpOnly"]),
                        "expires_utc": _prtime_to_iso((row["expiry"] or 0) * 1_000_000),
                    })
                conn.close()
            except sqlite3.Error as exc:
                warnings.append(f"Firefox cookies.sqlite error: {exc}")

        ff_ext = profile_path / "extensions.json"
        if ff_ext.is_file():
            try:
                data = json.loads(ff_ext.read_text(encoding="utf-8", errors="replace"))
                for addon in data.get("addons", []):
                    extensions.append({
                        "browser": browser_hint or "Firefox",
                        "id": addon.get("id", ""),
                        "name": addon.get("defaultLocale", {}).get("name", addon.get("id", "")),
                        "version": addon.get("version", ""),
                        "permissions": ", ".join(addon.get("userPermissions", {}).get("permissions", [])),
                    })
            except Exception as exc:
                warnings.append(f"Firefox extensions.json error: {exc}")

        # Chromium-based (History, Cookies, Bookmarks, Extensions)
        chrom_hist = profile_path / "History"
        if chrom_hist.is_file():
            try:
                conn = _safe_sqlite_copy(chrom_hist, tmp_dir)
                chk = conn.execute("PRAGMA integrity_check").fetchone()[0]
                integrity.append({"db": "History", "status": str(chk)})

                for row in conn.execute(
                    """
                    SELECT u.url, u.title, u.visit_count, v.visit_time
                    FROM urls u
                    LEFT JOIN visits v ON u.id = v.url
                    ORDER BY v.visit_time DESC LIMIT 2000
                    """
                ):
                    url = row["url"] or ""
                    history.append({
                        "browser": browser_hint or "Chromium",
                        "url": url,
                        "title": row["title"] or "",
                        "visit_count": row["visit_count"] or 0,
                        "visit_time_utc": _webkit_to_iso(row["visit_time"]),
                        "suspicious": _is_suspicious_url(url),
                    })

                try:
                    for row in conn.execute(
                        "SELECT target_path, tab_url, total_bytes, start_time, state FROM downloads ORDER BY start_time DESC LIMIT 500"
                    ):
                        downloads.append({
                            "browser": browser_hint or "Chromium",
                            "target_path": row["target_path"] or "",
                            "url": row["tab_url"] or "",
                            "bytes": row["total_bytes"] or 0,
                            "start_utc": _webkit_to_iso(row["start_time"]),
                            "state": str(row["state"]),
                        })
                except sqlite3.Error:
                    pass
                conn.close()
            except sqlite3.Error as exc:
                warnings.append(f"Chromium History error: {exc}")

        chrom_cookies = profile_path / "Cookies"
        if chrom_cookies.is_file():
            try:
                conn = _safe_sqlite_copy(chrom_cookies, tmp_dir)
                chk = conn.execute("PRAGMA integrity_check").fetchone()[0]
                integrity.append({"db": "Cookies", "status": str(chk)})
                for row in conn.execute("SELECT host_key, name, path, expires_utc, is_secure, is_httponly FROM cookies LIMIT 2000"):
                    cookies.append({
                        "browser": browser_hint or "Chromium",
                        "host": row["host_key"],
                        "name": row["name"],
                        "path": row["path"],
                        "secure": bool(row["is_secure"]),
                        "httponly": bool(row["is_httponly"]),
                        "expires_utc": _webkit_to_iso(row["expires_utc"]),
                    })
                conn.close()
            except sqlite3.Error as exc:
                warnings.append(f"Chromium Cookies error: {exc}")

        chrom_bm = profile_path / "Bookmarks"
        if chrom_bm.is_file():
            try:
                bm_data = json.loads(chrom_bm.read_text(encoding="utf-8", errors="replace"))
                def _walk_bm(node: dict) -> None:
                    if node.get("type") == "url":
                        bookmarks.append({
                            "browser": browser_hint or "Chromium",
                            "title": node.get("name", ""),
                            "url": node.get("url", ""),
                            "added_utc": _webkit_to_iso(int(node.get("date_added", 0) or 0)),
                        })
                    for child in node.get("children", []):
                        _walk_bm(child)
                for root_node in bm_data.get("roots", {}).values():
                    if isinstance(root_node, dict):
                        _walk_bm(root_node)
            except Exception as exc:
                warnings.append(f"Chromium Bookmarks error: {exc}")

        ext_dir = profile_path / "Extensions"
        if ext_dir.is_dir():
            for ext_id_dir in ext_dir.iterdir():
                if ext_id_dir.is_dir():
                    for ver_dir in ext_id_dir.iterdir():
                        mf = ver_dir / "manifest.json"
                        if mf.is_file():
                            try:
                                m = json.loads(mf.read_text(encoding="utf-8", errors="replace"))
                                extensions.append({
                                    "browser": browser_hint or "Chromium",
                                    "id": ext_id_dir.name,
                                    "name": m.get("name", ext_id_dir.name),
                                    "version": m.get("version", ver_dir.name),
                                    "permissions": ", ".join(str(p) for p in m.get("permissions", [])),
                                })
                            except Exception:
                                pass

    search_queries: list[dict[str, str]] = []
    domain_counts: Counter[str] = Counter()
    for h in history:
        url = h.get("url", "")
        parsed = urlparse(url)
        if parsed.netloc:
            domain_counts[parsed.netloc.lower()] += max(1, int(h.get("visit_count", 1) or 1))
        qs = parse_qs(parsed.query)
        for key in ("q", "p", "search_query", "query", "text"):
            if key in qs and qs[key]:
                search_queries.append({
                    "browser": h.get("browser", ""),
                    "timestamp_utc": h.get("visit_time_utc", ""),
                    "engine": parsed.netloc,
                    "query": qs[key][0][:200],
                    "url": url,
                })
                break

    return {
        "profile_path": str(profile_path),
        "history": history,
        "downloads": downloads,
        "cookies": cookies,
        "bookmarks": bookmarks,
        "extensions": extensions,
        "search_queries": search_queries,
        "top_domains": [{"domain": d, "visits": c} for d, c in domain_counts.most_common(100)],
        "integrity": integrity,
        "warnings": warnings,
    }
