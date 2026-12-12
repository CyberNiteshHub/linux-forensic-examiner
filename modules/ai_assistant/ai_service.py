"""Module 14: AI Forensic Investigation Assistant — Evidence-Grounded Offline & Local-LLM Service."""

from __future__ import annotations

import json
import urllib.request
from collections import Counter
from typing import Any

from app.database.db_manager import DatabaseManager


def build_offline_case_brief(db: DatabaseManager, case_id: str, question: str = "") -> str:
    """Generate a structured, evidence-grounded summary strictly from SQLite records."""
    case = db.get_case(case_id)
    if not case:
        return "No active case found."

    evidence = db.list_evidence(case_id)
    findings = db.list_findings(case_id)
    timeline_count = db.count_timeline_events(case_id)

    sev_counts = Counter(f["severity"] for f in findings)
    mod_counts = Counter(f["module"] for f in findings)

    lines = [
        f"=== AI INVESTIGATION ASSISTANT (OFFLINE EVIDENCE-GROUNDED MODE) ===",
        f"Case: {case['case_id']} — {case['title']} ({case['status']})",
        "",
        "[1. DIRECTLY OBSERVED EVIDENCE]",
        f"- Registered Evidence Items: {len(evidence)}",
    ]
    for e in evidence[:10]:
        lines.append(f"  * {e['evidence_id']}: {e['name']} ({e['evidence_type']}, SHA256={e['sha256'][:16]}..., Verified={bool(e['verified'])})")

    lines.append("")
    lines.append("[2. PARSER-DERIVED INFORMATION]")
    lines.append(f"- Total Findings Recorded: {len(findings)} | Severity breakdown: {dict(sev_counts)}")
    lines.append(f"- Findings by Module: {dict(mod_counts)}")
    lines.append(f"- Timeline Events Recorded: {timeline_count}")

    if question:
        q_low = question.lower()
        matched_f = [f for f in findings if q_low in (f["title"] + f["description"] + f["module"]).lower()]
        matched_t = db.query_timeline(case_id, keyword=question, newest_first=True, limit=-1)
        lines.append("")
        lines.append(f"[3. QUERY MATCH FOR: '{question}']")
        lines.append(f"- Matching Findings ({len(matched_f)}):")
        for f in matched_f[:8]:
            lines.append(f"  * [{f['severity']}] ({f['module']}) {f['title']} — {f['description'][:120]} [Ref: {f['source_ref']}]")
        lines.append(f"- Matching Timeline Events ({len(matched_t)}):")
        for t in matched_t[:8]:
            lines.append(f"  * {t['timestamp_utc'][:19]} [{t['source_module']}] {t['summary'][:120]}")
    else:
        lines.append("")
        lines.append("[3. KEY FINDINGS SUMMARY]")
        for f in findings[:10]:
            lines.append(f"  * [{f['severity']}] ({f['module']}) {f['title']} [Ref: {f['source_ref']}]")

    lines.extend([
        "",
        "[4. ANALYST INTERPRETATION & HYPOTHESIS]",
        "- Automated assistant notes: Correlate high-severity persistence, authentication, and network findings",
        "  chronologically before drawing conclusions. Temporal proximity does not prove causation.",
        "- All conclusions must be independently verified by the human forensic examiner.",
    ])
    return "\n".join(lines)


def query_local_llm(prompt: str, endpoint: str, model: str, timeout: int = 20) -> str:
    """Query a user-configured local LLM endpoint (e.g. Ollama) only when explicitly requested."""
    payload = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8", errors="replace"))
        return body.get("response", str(body))
