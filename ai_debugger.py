"""AI & deterministic offline debugger explaining LabVIEW VI diffs in plain English."""

from __future__ import annotations

import os
from typing import Any, Dict

import requests

DEFAULT_WORKER_URL = os.environ.get("LVDIFF_AI_WORKER_URL", "").strip()


def explain_diff_offline(report: Dict[str, Any]) -> str:
    a, b = report["vi_a"], report["vi_b"]
    dd = report.get("deep_diffs", {})
    sv = dd.get("subvis", {})
    arch_a = a.get("architecture", {})
    arch_b = b.get("architecture", {})
    proto_a = ", ".join(p["protocol"] for p in a.get("protocols", [])) or "None detected"
    proto_b = ", ".join(p["protocol"] for p in b.get("protocols", [])) or "None detected"
    lines = [
        f"### Functional Comparison: `{a['filename']}` → `{b['filename']}`",
        f"- **What VI-A does:** {a['summary']}",
        f"- **What VI-B does:** {b['summary']}",
        f"- **Architecture:** `{arch_a.get('name', 'Unknown')}` ({arch_a.get('confidence', 0)}%) → `{arch_b.get('name', 'Unknown')}` ({arch_b.get('confidence', 0)}%)",
        f"- **Connected SubVIs:** **{a.get('subvi_count', 0)} → {b.get('subvi_count', 0)}**"
        + (f" (+{len(sv.get('added', []))} / −{len(sv.get('removed', []))})" if sv else ""),
        f"- **Protocols:** {proto_a} → {proto_b}",
        f"- **Overall Risk:** **{report['risk'].upper()}** — {report['verdict']}",
        "",
        "### Root Differences & Potential Bugs to Check",
    ]
    for f in report.get("findings", [])[:12]:
        icon = "🔴" if f["severity"] == "critical" else ("🟡" if f["severity"] == "behavioral" else "ℹ️")
        lines.append(f"- {icon} **{f['title']}**: {f['detail']}")
    if sv.get("added") or sv.get("removed"):
        lines += [
            "",
            "### SubVI Connection Changes",
            f"- **Added (+):** {', '.join(sv.get('added', [])) or 'None'}",
            f"- **Removed (−):** {', '.join(sv.get('removed', [])) or 'None'}",
        ]
    enum_changes = [e for e in dd.get("enums", []) if e.get("status") != "same"]
    if enum_changes:
        lines += ["", "### Enum / State Machine Changes"]
        for ec in enum_changes[:6]:
            lines.append(
                f"- **`{ec['name']}` ({ec['status']}):** "
                f"+{', '.join(ec.get('added', [])) or 'none'} | −{', '.join(ec.get('removed', [])) or 'none'}"
            )
    if report.get("stage_comparison"):
        lines += ["", "### 5-Stage Execution Diff"]
        for st in report["stage_comparison"]:
            mark = "CHANGED" if st.get("changed") else "same"
            lines.append(f"- **{st['stage']}** (`{mark}`): {st['vi_b'][:180]}")
    va, vb = report.get("vi_analyzer_a") or {}, report.get("vi_analyzer_b") or {}
    if va and vb:
        lines += ["", f"### VI Analyzer Health: `{va.get('grade','?')} ({va.get('score',0)})` → `{vb.get('grade','?')} ({vb.get('score',0)})`"]
        for ch in vb.get("checks", []):
            if ch["status"] == "fail":
                lines.append(f"- ❌ **[{ch['id']}] {ch['test']}**: {ch['finding']} → *Fix:* {ch['recommendation']}")
    if report.get("improvement_plan"):
        lines += ["", "### Actionable Modification & Improvisation Plan"]
        for p in report["improvement_plan"][:8]:
            lines.append(f"- **[{p['priority']}] {p['title']}**: {p['action']}")
    lines += ["", "### Recommended Debug Steps"]
    for i, c in enumerate(report.get("checklist", []), 1):
        lines.append(f"{i}. {c}")
    return "\n".join(lines)


def explain_diff_ai(report: Dict[str, Any], worker_url: str = "") -> Dict[str, Any]:
    """Ask configured AI worker (LVDIFF_AI_WORKER_URL) for a senior-architect review, with deterministic offline analyzer."""
    url = (worker_url or DEFAULT_WORKER_URL).strip()
    offline = explain_diff_offline(report)
    if not url:
        return {"ok": True, "source": "offline-analyzer", "explanation": offline}

    dd = report.get("deep_diffs", {})
    sv = dd.get("subvis", {})
    prompt = (
        "You are a senior NI LabVIEW & ATE architect reviewing a diff between two LabVIEW VIs. "
        "Explain clearly in Markdown: (1) What each VI does, (2) Architecture & protocol differences, "
        "(3) Connected SubVI changes & likely bugs/regressions, and (4) Concrete bench debug steps.\n\n"
        f"VI-A: {report['vi_a']['filename']} (LV {report['vi_a']['labview_version']}, {report['vi_a'].get('architecture', {}).get('name', '?')}, {report['vi_a'].get('subvi_count', 0)} SubVIs) — {report['vi_a']['summary']}\n"
        f"VI-B: {report['vi_b']['filename']} (LV {report['vi_b']['labview_version']}, {report['vi_b'].get('architecture', {}).get('name', '?')}, {report['vi_b'].get('subvi_count', 0)} SubVIs) — {report['vi_b']['summary']}\n"
        f"SubVIs added: {', '.join(sv.get('added', [])) or 'none'} | removed: {', '.join(sv.get('removed', [])) or 'none'}\n"
        f"Risk: {report['risk']} | Verdict: {report['verdict']}\n"
        "Findings:\n" + "\n".join(f"- [{f['severity']}] {f['title']}: {f['detail']}" for f in report.get("findings", [])[:12])
    )
    try:
        r = requests.post(
            url.rstrip("/"),
            headers={"Content-Type": "application/json"},
            json={"message": prompt[:3800]},
            timeout=16,
        )
        if r.status_code == 200:
            data = r.json() if "json" in r.headers.get("content-type", "") else {"reply": r.text}
            reply = str(data.get("reply") or data.get("response") or "").strip()
            if reply:
                return {"ok": True, "source": "dost-ai-architect", "explanation": reply}
    except Exception:
        pass
    return {"ok": True, "source": "offline-analyzer", "explanation": offline}
