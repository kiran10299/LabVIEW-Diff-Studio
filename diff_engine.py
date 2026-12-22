"""Deep semantic LabVIEW comparison v3 — Flowcharts, Call Graphs, Enums, Types & 5-Stage Walkthrough."""

from __future__ import annotations

import difflib
import hashlib
import html
import re
import time
from pathlib import Path
from typing import Any, Dict, List

from flowchart_builder import (
    build_call_graph_svg,
    build_execution_flowchart_svg,
    build_mermaid_flowchart,
)
from instrument_flow import (
    build_instrument_flow_svg,
    build_instrument_mermaid,
    build_instrument_profile,
    diff_instrument_profiles,
)
from vi_analyzer import analyze_vi, build_improvement_plan

LABVIEW_EXTS = {".vi", ".ctl", ".vit", ".ctt", ".lvproj", ".lvlib", ".lvclass", ".xml"}


def _set_diff(a: List[str], b: List[str]) -> Dict[str, Any]:
    sa, sb = set(a), set(b)
    return {
        "added": sorted(sb - sa),
        "removed": sorted(sa - sb),
        "common": sorted(sa & sb),
        "count_a": len(sa),
        "count_b": len(sb),
        "unchanged_count": len(sa & sb),
    }


def _diff_enums(ea: List[Dict[str, Any]], eb: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Compare decoded LabVIEW VCTP Enum definitions (catches added/removed State Machine states!)."""
    def _group(lst: List[Dict[str, Any]]) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        for e in lst:
            nm = e.get("name", "Enum")
            if nm not in out or len(e.get("values", [])) > len(out[nm]):
                out[nm] = list(e.get("values", []))
        return out

    ga, gb = _group(ea), _group(eb)
    rows: List[Dict[str, Any]] = []
    for nm in sorted(set(ga) | set(gb)):
        va, vb = ga.get(nm), gb.get(nm)
        if va is not None and vb is None:
            rows.append({"name": nm, "status": "removed", "values_a": va, "values_b": [], "added": [], "removed": va})
        elif vb is not None and va is None:
            rows.append({"name": nm, "status": "added", "values_a": [], "values_b": vb, "added": vb, "removed": []})
        else:
            sa, sb = set(va or []), set(vb or [])
            st = "same" if va == vb else "modified"
            rows.append({
                "name": nm, "status": st,
                "values_a": va or [], "values_b": vb or [],
                "added": sorted(sb - sa), "removed": sorted(sa - sb),
            })
    return rows


def _diff_type_counts(ta: Dict[str, int], tb: Dict[str, int]) -> List[Dict[str, Any]]:
    rows = []
    for k in sorted(set(ta) | set(tb), key=lambda x: -(ta.get(x, 0) + tb.get(x, 0))):
        ca, cb = int(ta.get(k, 0)), int(tb.get(k, 0))
        rows.append({"type": k, "count_a": ca, "count_b": cb, "delta": cb - ca})
    return rows


def _pack_vi_summary(v: Dict[str, Any]) -> Dict[str, Any]:
    """Keep full v3 structured inventory (architecture, protocols, enums, types, walkthrough, icon)."""
    inv = v.get("subvi_inventory", {})
    return {
        "filename": v.get("filename"),
        "format": v.get("format"),
        "size_bytes": v.get("size_bytes", 0),
        "sha256": v.get("sha256", ""),
        "is_valid_rsrc": v.get("is_valid_rsrc", False),
        "rsrc_kind": v.get("rsrc_kind", ""),
        "labview_version": v.get("labview_version", "Unknown"),
        "password_protected": v.get("password_protected", False),
        "description": v.get("description", ""),
        "icon_data_url": v.get("icon_data_url", ""),
        "architecture": v.get("architecture", {"name": "Unknown", "confidence": 0, "evidence": []}),
        "protocols": v.get("protocols", []),
        "bd_elements": v.get("bd_elements", []),
        "fp_controls": v.get("fp_controls", []),
        "subvi_inventory": inv,
        "subvi_call_counts": v.get("subvi_call_counts", {}),
        "subvi_details": v.get("subvi_details", []),
        "enums": v.get("enums", []),
        "type_counts": v.get("type_counts", {}),
        "typed_signals": v.get("typed_signals", []),
        "bd_comments": v.get("bd_comments", []),
        "execution": v.get("execution", {}),
        "spaghetti": v.get("spaghetti", {"score": 0, "tier": "Clean", "express_vi_count": 0, "enum_count": 0, "total_typed_items": 0, "reasons": []}),
        "code_walkthrough": v.get("code_walkthrough", []),
        "categories": v.get("categories", {}),
        "summary": v.get("summary", ""),
        "warnings": v.get("warnings", []),
        "subvi_count": len(inv.get("subvis", [])),
        "express_vi_count": len(inv.get("express_vis", [])),
        "dll_count": len(inv.get("dlls", [])),
        "control_count": len(v.get("fp_controls", [])),
        "section_count": len(v.get("sections", {})),
    }


def _build_ate_safety_sheet(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """Compare hardware I/O specs & parse numeric unit deltas (e.g. 24.0 V -> 48.0 V (+100%))."""
    ca, cb = a.get("categories") or {}, b.get("categories") or {}
    val_re = re.compile(r"^\s*(-?\d+(?:\.\d+)?)\s*([A-Za-z%]+)\s*$")

    def _by_unit(items: List[str]) -> Dict[str, List[float]]:
        m: Dict[str, List[float]] = {}
        for s in items:
            mt = val_re.match(s)
            if mt:
                m.setdefault(mt.group(2).lower(), []).append(float(mt.group(1)))
        return m

    ua = _by_unit(ca.get("units_constants") or [])
    ub = _by_unit(cb.get("units_constants") or [])
    numeric_deltas: List[Dict[str, Any]] = []
    for unit in sorted(set(ua) | set(ub)):
        la, lb = sorted(ua.get(unit, [])), sorted(ub.get(unit, []))
        if la != lb:
            max_a = max(la) if la else None
            max_b = max(lb) if lb else None
            pct = None
            if max_a and max_b is not None and max_a != 0:
                pct = round(((max_b - max_a) / abs(max_a)) * 100.0, 1)
            numeric_deltas.append({
                "unit": unit,
                "values_a": ca.get("units_constants") and [x for x in ca.get("units_constants", []) if x.lower().endswith(" " + unit) or x.lower().endswith(unit)] or [],
                "values_b": cb.get("units_constants") and [x for x in cb.get("units_constants", []) if x.lower().endswith(" " + unit) or x.lower().endswith(unit)] or [],
                "max_a": max_a,
                "max_b": max_b,
                "pct_change": pct,
                "danger": bool(pct is not None and abs(pct) >= 50.0),
            })

    rows = []
    for key, label in (
        ("scpi_commands", "SCPI Commands"),
        ("visa_resources", "VISA / TCP / Serial"),
        ("modbus_refs", "Modbus / PLC Refs"),
        ("units_constants", "Numeric Limits & Timing"),
        ("file_paths", "Log & File Paths"),
    ):
        sa, sb = set(ca.get(key) or []), set(cb.get(key) or [])
        if sa or sb:
            rows.append({
                "category": label,
                "added": sorted(sb - sa),
                "removed": sorted(sa - sb),
                "unchanged": len(sa & sb),
                "changed": sa != sb,
            })

    return {
        "rows": rows,
        "numeric_deltas": numeric_deltas,
        "has_danger_jump": any(d["danger"] for d in numeric_deltas),
    }


def _build_stage_comparison(a: Dict[str, Any], b: Dict[str, Any]) -> List[Dict[str, str]]:
    wa = {s["stage"]: s["detail"] for s in a.get("code_walkthrough", [])}
    wb = {s["stage"]: s["detail"] for s in b.get("code_walkthrough", [])}
    stages = list(wa.keys()) or list(wb.keys())
    out = []
    for st in stages:
        da, db = wa.get(st, "—"), wb.get(st, "—")
        out.append({"stage": st, "vi_a": da, "vi_b": db, "changed": da != db})
    return out


def compare_parsed(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    identical = a.get("sha256") == b.get("sha256")
    findings: List[Dict[str, str]] = []

    def add(severity: str, category: str, title: str, detail: str) -> None:
        findings.append({"severity": severity, "category": category, "title": title, "detail": detail})

    # 1. Section-level RSRC binary diff
    all_secs = sorted(set(a.get("sections", {}).keys()) | set(b.get("sections", {}).keys()))
    section_diff: List[Dict[str, Any]] = []
    for sec in all_secs:
        sa = a.get("sections", {}).get(sec)
        sb = b.get("sections", {}).get(sec)
        if sa and not sb:
            status, sev = "removed", sa.get("default_severity", "behavioral")
        elif sb and not sa:
            status, sev = "added", sb.get("default_severity", "behavioral")
        elif sa["sha256"] != sb["sha256"]:
            status, sev = "modified", sa.get("default_severity", "behavioral")
        else:
            status, sev = "same", "none"
        label = (sb or sa or {}).get("label", sec)
        delta = (sb["size_bytes"] if sb else 0) - (sa["size_bytes"] if sa else 0)
        section_diff.append({
            "section": sec, "label": label, "status": status, "severity": sev,
            "size_a": sa["size_bytes"] if sa else 0,
            "size_b": sb["size_bytes"] if sb else 0,
            "delta_bytes": delta,
        })

    # 2. High-signal structural findings
    if identical:
        add("info", "Identity", "Files are byte-for-byte identical", "Both SHA-256 hashes match exactly — zero differences.")
    else:
        if a.get("labview_version") != b.get("labview_version"):
            add("critical", "Version", f"LabVIEW version changed: {a.get('labview_version')} → {b.get('labview_version')}",
                "Cross-version saves can require mass-compile or break older ATE stations.")
        arch_a = a.get("architecture", {}).get("name", "Unknown")
        arch_b = b.get("architecture", {}).get("name", "Unknown")
        if arch_a != arch_b:
            add("critical", "Architecture", f"Architecture changed: {arch_a} → {arch_b}",
                "The design pattern/execution model differs between VI-A and VI-B.")
        if a.get("password_protected") != b.get("password_protected"):
            add("critical", "Security", "Block Diagram password protection changed",
                f"VI-A locked={a.get('password_protected')} → VI-B locked={b.get('password_protected')}.")
        for sec_id, sev, cat, desc in (
            ("CONP", "critical", "Connector Pane (API)", "Terminal wiring/types changed — verify ALL caller SubVIs!"),
            ("BDHb", "critical", "Block Diagram Logic", "Actual diagram wires, nodes, or constants changed."),
            ("LIvi", "critical", "SubVI Linker Table", "Connected SubVI or library links changed."),
            ("FPHb", "behavioral", "Front Panel UI", "Controls, indicators, labels, or panel layout changed."),
            ("STRG", "behavioral", "Description & Strings", "VI documentation or embedded text changed."),
            ("VCTP", "behavioral", "Type Descriptors", "Data types of controls, wires, or clusters changed."),
        ):
            chg = next((s for s in section_diff if s["section"] == sec_id and s["status"] != "same"), None)
            if chg:
                add(sev, cat, f"{cat} ({sec_id}) {chg['status']} ({chg['delta_bytes']:+d} B)", desc)

    # 3. Deep inventory diffs
    inv_a = a.get("subvi_inventory", {})
    inv_b = b.get("subvi_inventory", {})
    subvi_diff = _set_diff(inv_a.get("subvis", []), inv_b.get("subvis", []))
    dll_diff = _set_diff(inv_a.get("dlls", []), inv_b.get("dlls", []))
    ctl_diff = _set_diff(inv_a.get("controls_typedefs", []), inv_b.get("controls_typedefs", []))
    lib_diff = _set_diff(inv_a.get("libraries", []), inv_b.get("libraries", []))
    proto_diff = _set_diff(
        [p["protocol"] for p in a.get("protocols", [])],
        [p["protocol"] for p in b.get("protocols", [])],
    )
    bd_elem_diff = _set_diff(a.get("bd_elements", []), b.get("bd_elements", []))
    fp_ctrl_diff = _set_diff(a.get("fp_controls", []), b.get("fp_controls", []))
    enum_diff = _diff_enums(a.get("enums", []), b.get("enums", []))
    type_diff = _diff_type_counts(a.get("type_counts", {}), b.get("type_counts", {}))
    comment_diff = _set_diff(a.get("bd_comments", []), b.get("bd_comments", []))
    sig_diff = _set_diff(
        [f"{s['name']} ({s['type']})" for s in a.get("typed_signals", [])],
        [f"{s['name']} ({s['type']})" for s in b.get("typed_signals", [])],
    )

    # Enum / State Machine state changes
    for ed in enum_diff:
        if ed["status"] == "modified" and (ed["added"] or ed["removed"]):
            add(
                "critical", "Enum / States",
                f"Enum '{ed['name']}' values changed",
                f"+{', '.join(ed['added']) or 'none'} | −{', '.join(ed['removed']) or 'none'}",
            )

    # SubVI call multiplicity changes
    cc_a, cc_b = a.get("subvi_call_counts", {}), b.get("subvi_call_counts", {})
    cc_changes = []
    for sv in sorted(set(cc_a) & set(cc_b)):
        if cc_a[sv] != cc_b[sv]:
            cc_changes.append({"name": sv, "count_a": cc_a[sv], "count_b": cc_b[sv]})
            add("behavioral", "SubVI Call Count", f"'{sv}' call count changed: ×{cc_a[sv]} → ×{cc_b[sv]}",
                "Same SubVI is wired a different number of times on the Block Diagram.")

    if subvi_diff["added"] or subvi_diff["removed"]:
        add("critical", "Connected SubVIs",
            f"Connected SubVIs changed: {subvi_diff['count_a']} → {subvi_diff['count_b']}",
            f"+{len(subvi_diff['added'])} added ({', '.join(subvi_diff['added'][:5]) or 'none'}) | −{len(subvi_diff['removed'])} removed ({', '.join(subvi_diff['removed'][:5]) or 'none'})")
    if proto_diff["added"] or proto_diff["removed"]:
        add("critical", "Protocols",
            "Communication protocols changed",
            f"+{', '.join(proto_diff['added']) or 'none'} | −{', '.join(proto_diff['removed']) or 'none'}")
    if dll_diff["added"] or dll_diff["removed"]:
        add("critical", "DLLs",
            f"Native DLL calls changed: {dll_diff['count_a']} → {dll_diff['count_b']}",
            f"+{', '.join(dll_diff['added']) or 'none'} | −{', '.join(dll_diff['removed']) or 'none'}")

    cat_meta = [
        ("scpi_commands", "critical", "SCPI Instrument Commands"),
        ("visa_resources", "critical", "VISA / Serial / TCP Addresses"),
        ("modbus_refs", "critical", "Modbus / PLC References"),
        ("error_messages", "behavioral", "Error & Interlock Messages"),
        ("file_paths", "behavioral", "File Paths / Log Formats"),
        ("units_constants", "behavioral", "Timing / Unit Constants"),
    ]
    cat_diffs: Dict[str, Dict[str, Any]] = {"dependencies": subvi_diff}
    for key, sev, title in cat_meta:
        d = _set_diff(a.get("categories", {}).get(key, []), b.get("categories", {}).get(key, []))
        cat_diffs[key] = d
        if d["added"] or d["removed"]:
            parts = []
            if d["added"]:
                parts.append(f"+{len(d['added'])} ({', '.join(d['added'][:4])})")
            if d["removed"]:
                parts.append(f"−{len(d['removed'])} ({', '.join(d['removed'][:4])})")
            add(sev, title, f"{title} changed", " | ".join(parts))

    text_diff: List[str] = []
    if a.get("format") == "xml" and b.get("format") == "xml":
        text_diff = list(
            difflib.unified_diff(
                a.get("xml_lines", []), b.get("xml_lines", []),
                fromfile=a.get("filename", "A"), tofile=b.get("filename", "B"),
                lineterm="", n=2,
            )
        )[:260]

    crit_n = sum(1 for f in findings if f["severity"] == "critical")
    beh_n = sum(1 for f in findings if f["severity"] == "behavioral")
    if identical:
        verdict, risk = "Identical — No differences found.", "none"
    elif crit_n > 0:
        verdict = f"High-impact difference: {subvi_diff['count_a']} → {subvi_diff['count_b']} SubVIs, {crit_n} critical & {beh_n} behavioral change(s)."
        risk = "high"
    elif beh_n > 0:
        verdict = f"Behavioral / UI update: {beh_n} behavioral finding(s) across {sum(1 for s in section_diff if s['status'] != 'same')} section(s)."
        risk = "medium"
    else:
        verdict = "Cosmetic / metadata-only change (timestamps, icon, or recompile cache)."
        risk = "low"

    checklist: List[str] = []
    if identical:
        checklist.append("No action required — files match byte-for-byte.")
    else:
        if a.get("labview_version") != b.get("labview_version"):
            checklist.append("Verify target test PC runs the matching LabVIEW version or mass-compile after review.")
        if any(f["category"] == "Enum / States" for f in findings):
            checklist.append("Review every added/removed State Machine enum value for missing transitions or unhandled safety cases.")
        if any(f["category"] == "Connector Pane (API)" for f in findings):
            checklist.append("Verify every caller VI for broken run arrows after Connector Pane changes.")
        if subvi_diff["removed"]:
            checklist.append(f"Confirm removal of SubVI(s) is intentional: {', '.join(subvi_diff['removed'][:4])}")
        if cat_diffs["scpi_commands"]["added"] or cat_diffs["scpi_commands"]["removed"]:
            checklist.append("Double-check changed SCPI commands against instrument manual before energizing DUT.")
        if cat_diffs["modbus_refs"]["added"] or cat_diffs["modbus_refs"]["removed"]:
            checklist.append("Cross-check Modbus register offsets (0-based vs 1-based) and PLC safety interlocks.")
        checklist.append("Inspect the Visual Flowcharts & SubVI Call Graph tabs, then run Original NI Report + Snippets for wire-by-wire screenshots.")

    ex_a = a.get("execution") or {}
    ex_b = b.get("execution") or {}
    vian_a = analyze_vi(a)
    vian_b = analyze_vi(b)

    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "identical": identical,
        "risk": risk,
        "verdict": verdict,
        "counts": {
            "critical": crit_n,
            "behavioral": beh_n,
            "sections_changed": sum(1 for s in section_diff if s["status"] != "same"),
            "sections_total": len(section_diff),
            "subvis_a": subvi_diff["count_a"],
            "subvis_b": subvi_diff["count_b"],
            "dlls_a": dll_diff["count_a"],
            "dlls_b": dll_diff["count_b"],
            "enums_changed": sum(1 for e in enum_diff if e["status"] != "same"),
            "complexity_a": ex_a.get("complexity_score", 0),
            "complexity_b": ex_b.get("complexity_score", 0),
            "revisions_a": ex_a.get("revision_count"),
            "revisions_b": ex_b.get("revision_count"),
            "health_a": vian_a["score"],
            "health_b": vian_b["score"],
            "grade_a": vian_a["grade"],
            "grade_b": vian_b["grade"],
        },
        "vi_a": _pack_vi_summary(a),
        "vi_b": _pack_vi_summary(b),
        "vi_analyzer_a": vian_a,
        "vi_analyzer_b": vian_b,
        "deep_diffs": {
            "subvis": subvi_diff,
            "subvi_call_changes": cc_changes,
            "dlls": dll_diff,
            "controls_typedefs": ctl_diff,
            "libraries": lib_diff,
            "protocols": proto_diff,
            "bd_elements": bd_elem_diff,
            "fp_controls": fp_ctrl_diff,
            "enums": enum_diff,
            "type_counts": type_diff,
            "typed_signals": sig_diff,
            "bd_comments": comment_diff,
        },
        "stage_comparison": _build_stage_comparison(a, b),
        "flowcharts": {
            "svg_a": build_execution_flowchart_svg(a, b, side="a"),
            "svg_b": build_execution_flowchart_svg(b, a, side="b"),
            "call_graph_svg": build_call_graph_svg(a, b),
            "mermaid_a": build_mermaid_flowchart(a),
            "mermaid_b": build_mermaid_flowchart(b),
        },
        "section_diff": section_diff,
        "category_diffs": cat_diffs,
        "ate_safety_sheet": _build_ate_safety_sheet(a, b),
        "findings": findings,
        "checklist": checklist,
        "text_diff": text_diff,
    }
    inst_a = build_instrument_profile(a)
    inst_b = build_instrument_profile(b)
    report["instrument_a"] = inst_a
    report["instrument_b"] = inst_b
    report["instrument_svg_a"] = build_instrument_flow_svg(inst_a, f"{a.get('filename', 'VI-A')} — Instrument Flow")
    report["instrument_svg_b"] = build_instrument_flow_svg(inst_b, f"{b.get('filename', 'VI-B')} — Instrument Flow")
    report["instrument_mermaid_a"] = build_instrument_mermaid(inst_a)
    report["instrument_mermaid_b"] = build_instrument_mermaid(inst_b)
    report["instrument_diff"] = diff_instrument_profiles(inst_a, inst_b)
    report["improvement_plan"] = build_improvement_plan(report)
    return report


def compare_folders(dir_a: str | Path, dir_b: str | Path) -> Dict[str, Any]:
    pa, pb = Path(dir_a), Path(dir_b)
    if not pa.is_dir() or not pb.is_dir():
        return {"ok": False, "error": "Both paths must be existing directories."}

    def _collect(root: Path) -> Dict[str, Path]:
        out: Dict[str, Path] = {}
        for f in root.rglob("*"):
            if f.is_file() and f.suffix.lower() in LABVIEW_EXTS:
                out[str(f.relative_to(root)).replace("\\", "/")] = f
        return out

    fa, fb = _collect(pa), _collect(pb)
    rows = []
    for rel in sorted(set(fa.keys()) | set(fb.keys()))[:300]:
        if rel in fa and rel not in fb:
            rows.append({"path": rel, "status": "removed", "path_a": str(fa[rel]), "path_b": ""})
        elif rel in fb and rel not in fa:
            rows.append({"path": rel, "status": "added", "path_a": "", "path_b": str(fb[rel])})
        else:
            ha = hashlib.sha256(fa[rel].read_bytes()).hexdigest()
            hb = hashlib.sha256(fb[rel].read_bytes()).hexdigest()
            rows.append({"path": rel, "status": "same" if ha == hb else "modified", "path_a": str(fa[rel]), "path_b": str(fb[rel])})
    return {
        "ok": True, "dir_a": str(pa), "dir_b": str(pb),
        "summary": {
            "total": len(rows),
            "modified": sum(1 for r in rows if r["status"] == "modified"),
            "added": sum(1 for r in rows if r["status"] == "added"),
            "removed": sum(1 for r in rows if r["status"] == "removed"),
            "same": sum(1 for r in rows if r["status"] == "same"),
        },
        "files": rows,
    }


def export_markdown(report: Dict[str, Any]) -> str:
    a, b = report["vi_a"], report["vi_b"]
    dd = report.get("deep_diffs", {})
    fc = report.get("flowcharts", {})
    lines = [
        f"# LabVIEW Deep Diff Report: `{a['filename']}` → `{b['filename']}`",
        "",
        f"**Verdict:** {report['verdict']} · **Risk:** `{report['risk'].upper()}`",
        "",
        "## Side-by-Side Inventory",
        f"| Property | VI-A (`{a['filename']}`) | VI-B (`{b['filename']}`) |",
        "|---|---|---|",
        f"| LabVIEW Version | `{a['labview_version']}` | `{b['labview_version']}` |",
        f"| Architecture | {a['architecture']['name']} ({a['architecture']['confidence']}%) | {b['architecture']['name']} ({b['architecture']['confidence']}%) |",
        f"| Connected SubVIs | {a['subvi_count']} | {b['subvi_count']} |",
        f"| Native DLLs | {a['dll_count']} | {b['dll_count']} |",
        f"| Complexity | {(a.get('execution') or {}).get('complexity_score', 0)}/100 ({(a.get('execution') or {}).get('complexity_tier', '?')}) | {(b.get('execution') or {}).get('complexity_score', 0)}/100 ({(b.get('execution') or {}).get('complexity_tier', '?')}) |",
        f"| Protocols | {', '.join(p['protocol'] for p in a['protocols']) or 'None detected'} | {', '.join(p['protocol'] for p in b['protocols']) or 'None detected'} |",
        "",
        "## 5-Stage Code Explanation",
    ]
    for st in report.get("stage_comparison", []):
        mark = "⚠️ CHANGED" if st.get("changed") else "Unchanged"
        lines += [f"### {st['stage']} ({mark})", f"- **VI-A:** {st['vi_a']}", f"- **VI-B:** {st['vi_b']}", ""]
    if fc.get("mermaid_a"):
        lines += [f"## Flowchart — VI-A (`{a['filename']}`)", "```mermaid", fc["mermaid_a"], "```", ""]
    if fc.get("mermaid_b"):
        lines += [f"## Flowchart — VI-B (`{b['filename']}`)", "```mermaid", fc["mermaid_b"], "```", ""]
    lines += [
        "## Connected SubVI Diff",
        f"- **Added (+):** {', '.join(dd.get('subvis', {}).get('added', [])) or 'None'}",
        f"- **Removed (−):** {', '.join(dd.get('subvis', {}).get('removed', [])) or 'None'}",
        f"- **Common:** {len(dd.get('subvis', {}).get('common', []))}",
        "",
        "## Key Findings",
    ]
    for f in report.get("findings", []):
        lines.append(f"- **[{f['severity'].upper()}] {f['title']}** — {f['detail']}")
    va, vb = report.get("vi_analyzer_a") or {}, report.get("vi_analyzer_b") or {}
    if va and vb:
        lines += ["", f"## VI Analyzer Health Score: `{va.get('grade','?')} ({va.get('score',0)})` → `{vb.get('grade','?')} ({vb.get('score',0)})`"]
        for ch in vb.get("checks", []):
            if ch["status"] in ("fail", "warn"):
                lines.append(f"- **[{ch['status'].upper()} · {ch['id']}] {ch['test']}** — {ch['finding']} *Fix:* {ch['recommendation']}")
    if report.get("improvement_plan"):
        lines += ["", "## Prioritized Modification & Improvisation Plan"]
        for p in report["improvement_plan"]:
            lines.append(f"- **[{p['priority']}] {p['title']}** ({p['area']}) — {p['action']}")
    inst_a = report.get("instrument_a") or {}
    inst_b = report.get("instrument_b") or {}
    if inst_a or inst_b:
        lines += ["", "## Instrument Protocols & Communication Flow"]
        for tag, prof, mm in (
            ("VI-A", inst_a, report.get("instrument_mermaid_a", "")),
            ("VI-B", inst_b, report.get("instrument_mermaid_b", "")),
        ):
            lines.append(f"### {tag}")
            for pr in (prof.get("protocols") or []):
                lines.append(f"- **{pr['name']}** — Resources: {', '.join(pr.get('resources') or []) or '—'} | Steps: {' → '.join(s['step'] for s in (pr.get('steps') or [])) or '—'}")
            if not (prof.get("protocols") or []):
                lines.append("- No hardware bus detected.")
            if mm:
                lines += ["```mermaid", mm, "```"]
    lines += ["", "## Pre-Deploy Debug Checklist"]
    for c in report.get("checklist", []):
        lines.append(f"- [ ] {c}")
    return "\n".join(lines)


def export_html(report: Dict[str, Any]) -> str:
    e = html.escape
    a, b = report["vi_a"], report["vi_b"]
    fc = report.get("flowcharts", {})
    rows = "".join(
        f"<tr><td><code>{e(s['section'])}</code></td><td>{e(s['label'])}</td><td>{e(s['status'])}</td>"
        f"<td>{s['size_a']:,}</td><td>{s['size_b']:,}</td><td>{s['delta_bytes']:+,}</td></tr>"
        for s in report.get("section_diff", [])
    )
    st_rows = "".join(
        f"<tr><td><b>{e(st['stage'])}</b></td><td>{e(st['vi_a'])}</td><td>{e(st['vi_b'])}</td></tr>"
        for st in report.get("stage_comparison", [])
    )
    frows = "".join(f"<li><b>[{e(f['severity'].upper())}] {e(f['title'])}</b>: {e(f['detail'])}</li>" for f in report.get("findings", []))
    crows = "".join(f"<li>{e(c)}</li>" for c in report.get("checklist", []))
    prows = "".join(
        f"<li><b>[{e(p['priority'])}] {e(p['title'])}</b> ({e(p['area'])}): {e(p['action'])}</li>"
        for p in report.get("improvement_plan", [])
    )
    va, vb = report.get("vi_analyzer_a") or {}, report.get("vi_analyzer_b") or {}
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>LabVIEW Deep Diff Report v4</title>"
        "<style>body{font-family:Segoe UI,system-ui,sans-serif;background:#070d19;color:#e2e8f0;padding:28px;max-width:1180px;margin:auto}"
        "table{width:100%;border-collapse:collapse;margin:14px 0}th,td{padding:8px 10px;border:1px solid #24344e;text-align:left;vertical-align:top}"
        "th{background:#12203a;color:#67e8f9}code{color:#a5f3fc}.card{background:#0f1a30;border:1px solid #24344e;border-radius:12px;padding:16px;margin:12px 0}"
        ".fcgrid{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:900px){.fcgrid{grid-template-columns:1fr}}</style></head><body>"
        f"<h1>LabVIEW Deep Diff Report v4</h1><p><b>{e(a['filename'])}</b> &rarr; <b>{e(b['filename'])}</b></p>"
        f"<div class='card'><b>Verdict ({e(report['risk'].upper())}):</b> {e(report['verdict'])} &nbsp;|&nbsp; "
        f"<b>VI Analyzer:</b> {e(str(va.get('grade','?')))} ({va.get('score',0)}) &rarr; {e(str(vb.get('grade','?')))} ({vb.get('score',0)})</div>"
        f"<div class='card'><h3>Modification &amp; Improvisation Plan</h3><ul>{prows}</ul></div>"
        f"<div class='card'><h3>Execution Flowcharts (Side-by-Side)</h3><div class='fcgrid'><div><h4>VI-A</h4>{fc.get('svg_a','')}</div><div><h4>VI-B</h4>{fc.get('svg_b','')}</div></div></div>"
        f"<div class='card'><h3>Instrument Communication Flow</h3><div class='fcgrid'><div><h4>VI-A</h4>{report.get('instrument_svg_a','')}</div><div><h4>VI-B</h4>{report.get('instrument_svg_b','')}</div></div></div>"
        f"<div class='card'><h3>SubVI &amp; Dependency Call Graph</h3>{fc.get('call_graph_svg','')}</div>"
        f"<div class='card'><h3>5-Stage Execution Code Explanation</h3><table><tr><th>Stage</th><th>VI-A</th><th>VI-B</th></tr>{st_rows}</table></div>"
        f"<div class='card'><h3>Key Findings</h3><ul>{frows}</ul></div>"
        f"<div class='card'><h3>Pre-Deploy Debug Checklist</h3><ul>{crows}</ul></div>"
        f"<div class='card'><h3>RSRC Binary Section Diff</h3><table><tr><th>ID</th><th>Meaning</th><th>Status</th><th>VI-A (B)</th><th>VI-B (B)</th><th>Delta</th></tr>{rows}</table></div>"
        "</body></html>"
    )

