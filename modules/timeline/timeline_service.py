"""Module 10: Timeline Correlation & Activity Analysis Service."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any


def format_timeline_utc(timestamp: str) -> str:
    """Return a sortable ISO timestamp in UTC for a timeline view."""
    try:
        parsed = datetime.fromisoformat(timestamp.removesuffix("Z"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return ""


def correlate_timeline_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Identify cross-module time-window bursts, per-user activity pivots, and marked events."""
    correlations: list[dict[str, Any]] = []

    # 1. Investigator-marked pivot events
    for ev in events:
        marker = (ev.get("marker") or "").strip()
        if marker:
            correlations.append({
                "type": f"Marked Pivot ({marker})",
                "subject": ev.get("timestamp_utc", "")[:19],
                "modules": ev.get("source_module", ""),
                "count": 1,
                "details": f"[{ev.get('category', '')}] {ev.get('summary', '')[:160]}",
            })

    # 2. 10-minute UTC cross-module correlation windows
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        ts = ev.get("timestamp_utc") or ""
        if len(ts) >= 15:
            # YYYY-MM-DDTHH:M (10-minute bucket)
            bucket_key = ts[:15] + "0"
            buckets[bucket_key].append(ev)

    bursts: list[tuple[int, int, str, list[dict[str, Any]]]] = []
    for b_key, b_evs in buckets.items():
        mods = sorted({e.get("source_module", "") for e in b_evs if e.get("source_module")})
        if len(mods) >= 2 or len(b_evs) >= 15:
            bursts.append((len(mods), len(b_evs), b_key, b_evs))
    bursts.sort(key=lambda x: (x[0], x[1]), reverse=True)

    for n_mods, n_evs, b_key, b_evs in bursts[:30]:
        mods = sorted({e.get("source_module", "") for e in b_evs if e.get("source_module")})
        top_cats = ", ".join(f"{c}({cnt})" for c, cnt in Counter(e.get("category", "") for e in b_evs).most_common(4))
        correlations.append({
            "type": "Cross-Module Burst" if n_mods >= 2 else "High-Activity Window",
            "subject": f"{b_key}..+10m UTC",
            "modules": ", ".join(mods),
            "count": n_evs,
            "details": f"Top categories: {top_cats}",
        })

    # 3. Per-user cross-module pivot summary
    by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        u = (ev.get("user") or "").strip()
        if u:
            by_user[u].append(ev)

    for u, u_evs in sorted(by_user.items(), key=lambda kv: len(kv[1]), reverse=True)[:25]:
        mods = sorted({e.get("source_module", "") for e in u_evs if e.get("source_module")})
        ts_list = [e.get("timestamp_utc", "")[:19] for e in u_evs if e.get("timestamp_utc")]
        first_ts = min(ts_list) if ts_list else ""
        last_ts = max(ts_list) if ts_list else ""
        hi_med = sum(1 for e in u_evs if e.get("severity") in ("High", "Medium"))
        correlations.append({
            "type": "User Pivot",
            "subject": u,
            "modules": ", ".join(mods),
            "count": len(u_evs),
            "details": f"Range: {first_ts} -> {last_ts} | High/Medium={hi_med}",
        })

    return correlations
