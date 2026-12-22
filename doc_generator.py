"""Detailed Markdown + Self-Contained HTML Documentation Generator (LabVIEW Diff Studio v7).

Scans a project folder or explicit VI list (strictly read-only!) and writes:
  - PROJECT_DOCUMENTATION.md  (or <VI>_DOCUMENTATION.md)
  - PROJECT_DOCUMENTATION.html (or <VI>_DOCUMENTATION.html — offline inline SVGs, sticky TOC + search, @media print)
always under DOCS_ROOT (`<app>/docs_output/<sanitized>_<timestamp>/`).
"""

from __future__ import annotations

import html
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from flowchart_builder import build_execution_flowchart_svg, build_mermaid_flowchart
from instrument_flow import (
    build_instrument_flow_svg,
    build_instrument_mermaid,
    build_instrument_profile,
)
from project_impact import analyze_project_impact
from vi_analyzer import analyze_vi, build_single_vi_audit
from vi_parser import parse_labview_file

DOCS_ROOT = Path(__file__).parent / "docs_output"


def _slug(text: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "_", str(text or "item")).strip("_").lower()
    return s[:64] or "item"


def _safe_name(text: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_\-]+", "_", str(text or "project")).strip("_")
    return s[:48] or "project"


def _grade(score: float) -> str:
    if score >= 92:
        return "A+"
    if score >= 84:
        return "A"
    if score >= 74:
        return "B"
    if score >= 62:
        return "C"
    if score >= 48:
        return "D"
    return "F"


def _build_project_mermaid(nodes: List[Dict[str, Any]], max_edges: int = 80) -> str:
    id_map: Dict[str, str] = {}
    lines = ["flowchart LR"]
    edge_count = 0
    for n in nodes:
        if edge_count >= max_edges:
            break
        src = n["name"]
        if src not in id_map:
            id_map[src] = f"N{len(id_map) + 1}"
            lbl = re.sub(r'["\[\]{}()<>|]', " ", src)
            lines.append(f'  {id_map[src]}["{lbl}"]')
        for dst in (n.get("calls") or []):
            if edge_count >= max_edges:
                break
            if dst not in id_map:
                id_map[dst] = f"N{len(id_map) + 1}"
                lbl = re.sub(r'["\[\]{}()<>|]', " ", dst)
                lines.append(f'  {id_map[dst]}["{lbl}"]')
            lines.append(f"  {id_map[src]} --> {id_map[dst]}")
            edge_count += 1
    if edge_count == 0:
        lines.append('  EMPTY["No internal VI-to-VI links detected"]')
    return "\n".join(lines)


def generate_docs(
    folder: str = "",
    files: Optional[List[str]] = None,
    out_root: Path | str = DOCS_ROOT,
    title: str = "",
    max_files: int = 200,
) -> Dict[str, Any]:
    t0 = time.time()
    out_base = Path(out_root).resolve()
    single_mode = False
    root_dir: Optional[Path] = None
    target_files: List[Path] = []

    if files:
        target_files = [Path(f).resolve() for f in files if Path(f).is_file()]
        if not target_files:
            return {"ok": False, "error": "No valid VI files provided."}
        single_mode = len(target_files) == 1
        stem = _safe_name(target_files[0].stem if single_mode else (title or "selected_vis"))
        root_dir = target_files[0].parent
    elif folder:
        root_dir = Path(folder.strip().strip('"')).resolve()
        if not root_dir.is_dir():
            return {"ok": False, "error": f"Folder not found: {root_dir}"}
        target_files = sorted(
            [f for f in root_dir.rglob("*") if f.is_file() and f.suffix.lower() in (".vi", ".ctl", ".vit", ".ctt")],
            key=lambda p: (len(p.parts), p.name.lower()),
        )[:max_files]
        if not target_files:
            return {"ok": False, "error": "No .vi / .ctl files found in that folder."}
        stem = _safe_name(title or root_dir.name)
    else:
        return {"ok": False, "error": "Provide either folder or files."}

    # Safety check: never write inside the scanned source folder
    if root_dir and str(out_base).lower().startswith(str(root_dir).lower()):
        return {"ok": False, "error": f"Refusing to write docs inside source folder: {root_dir}"}

    ts_tag = time.strftime("%Y%m%d_%H%M%S")
    out_dir = out_base / f"{stem}_{ts_tag}"
    out_dir.mkdir(parents=True, exist_ok=True)
    doc_title = title or (target_files[0].name if single_mode else f"{root_dir.name} — LabVIEW Project Documentation")

    impact: Optional[Dict[str, Any]] = None
    impact_by_name: Dict[str, Dict[str, Any]] = {}
    if not single_mode and root_dir and not files:
        imp = analyze_project_impact(root_dir, max_files=max_files)
        if imp.get("ok"):
            impact = imp
            impact_by_name = {n["name"]: n for n in (imp.get("nodes") or [])}

    entries: List[Dict[str, Any]] = []
    failed: List[Dict[str, str]] = []
    proto_agg: Dict[str, Dict[str, Any]] = {}
    inst_agg: Dict[str, List[str]] = {}
    lv_vers: Counter = Counter()

    for f in target_files:
        try:
            vi = parse_labview_file(f)
            vian = analyze_vi(vi)
            inst = build_instrument_profile(vi)
            audit = build_single_vi_audit(vi)
            rel = str(f.relative_to(root_dir)).replace("\\", "/") if (root_dir and str(f).lower().startswith(str(root_dir).lower())) else f.name
            lv_vers[vi.get("labview_version", "Unknown")] += 1

            for pr in (inst.get("protocols") or []):
                pn = pr["name"]
                slot = proto_agg.setdefault(pn, {
                    "name": pn,
                    "explanation": pr["explanation"],
                    "physical_layer": pr["physical_layer"],
                    "labview_apis": pr["labview_apis"],
                    "typical_sequence": pr["typical_sequence"],
                    "debug_tips": pr["debug_tips"],
                    "vis": [],
                    "resources": [],
                })
                if f.name not in slot["vis"]:
                    slot["vis"].append(f.name)
                for r in (pr.get("resources") or []):
                    if r not in slot["resources"] and len(slot["resources"]) < 24:
                        slot["resources"].append(r)

            for dv in (inst.get("instruments") or []):
                dl = inst_agg.setdefault(dv["device"], [])
                for ev in (dv.get("evidence") or []):
                    if ev not in dl and len(dl) < 8:
                        dl.append(ev)

            entries.append({
                "name": f.name,
                "slug": _slug(rel),
                "rel_path": rel,
                "vi": vi,
                "vian": vian,
                "spag": vi.get("spaghetti") or {},
                "inst": inst,
                "inst_svg": build_instrument_flow_svg(inst, f"{f.name} — Instrument Flow"),
                "inst_mermaid": build_instrument_mermaid(inst),
                "exec_svg": build_execution_flowchart_svg(vi, None, side="a"),
                "exec_mermaid": build_mermaid_flowchart(vi),
                "refactor": audit.get("refactor_plan") or [],
                "impact_node": impact_by_name.get(f.name) or {},
            })
        except Exception as exc:
            failed.append({"file": str(f), "error": str(exc)})

    avg_health = round(sum(e["vian"]["score"] for e in entries) / max(1, len(entries)), 1)
    worst_spag = sorted(entries, key=lambda x: -(x["spag"].get("score") or 0))[:8]
    gen_ts = time.strftime("%Y-%m-%d %H:%M:%S")

    # ---------------- MARKDOWN ----------------
    md: List[str] = [
        f"# {doc_title}",
        "",
        f"> Generated by **LabVIEW Diff Studio v7** on `{gen_ts}` · Source: `{root_dir}` · Files documented: **{len(entries)}** (failed: {len(failed)})",
        "",
        "## Table of Contents",
        "- [1. Project Overview](#1-project-overview)",
    ]
    if impact:
        md.append("- [2. Project Dependency Map](#2-project-dependency-map)")
    md.append("- [3. Instrument & Protocol Guide](#3-instrument--protocol-guide)")
    md.append("- [4. Per-VI Documentation](#4-per-vi-documentation)")
    for en in entries:
        md.append(f"  - [{en['name']}](#{en['slug']})")
    md.append("- [5. Limitations & Notes](#5-limitations--notes)")
    md.append("")

    md += [
        "## 1. Project Overview",
        "",
        f"| Metric | Value |",
        f"|---|---|",
        f"| Files Documented | **{len(entries)}** ({len(failed)} failed) |",
        f"| LabVIEW Versions | {', '.join(f'`{k}` ({v})' for k, v in lv_vers.most_common())} |",
        f"| Average VI Analyzer Health | **`{_grade(avg_health)}` ({avg_health}/100)** |",
        f"| Protocols Detected | **{len(proto_agg)}** |",
        f"| Devices / Instruments Hinted | **{len(inst_agg)}** |",
    ]
    if impact:
        sm = impact["summary"]
        md += [
            f"| Top-Level Entry VIs | **{sm['entry_vis']}** |",
            f"| Orphan / Unreferenced VIs | **{sm['orphan_vis']}** |",
            f"| Call Links | **{sm['edges']}** |",
            f"| Missing External Deps | **{sm['missing_count']}** |",
            f"| Circular Cycles | **{sm['cycles_count']}** |",
        ]
    md.append("")
    if worst_spag:
        md += ["### Highest Spaghetti Debt VIs", "| VI | Spaghetti | Health | SubVIs | Express VIs |", "|---|---|---|---|---|"]
        for w in worst_spag:
            md.append(f"| `{w['name']}` | {w['spag'].get('score',0)}/100 ({w['spag'].get('tier','')}) | {w['vian']['grade']} ({w['vian']['score']}) | {len((w['vi'].get('subvi_inventory') or {}).get('subvis') or [])} | {w['spag'].get('express_vi_count',0)} |")
        md.append("")

    if impact:
        md += [
            "## 2. Project Dependency Map",
            "",
            "```mermaid",
            _build_project_mermaid(impact.get("nodes") or [], max_edges=80),
            "```",
            "",
        ]
        if impact.get("missing_dependencies"):
            md.append("### Missing External Dependencies")
            for m in impact["missing_dependencies"][:25]:
                md.append(f"- `{m['dependency']}` — referenced by {', '.join(m['referenced_by'][:5])}")
            md.append("")

    md += ["## 3. Instrument & Protocol Guide", ""]
    if proto_agg:
        for pn, pd in proto_agg.items():
            md += [
                f"### {pn}",
                f"**Physical Layer:** {pd['physical_layer']}  ",
                f"**Used by ({len(pd['vis'])} VI):** {', '.join(f'`{v}`' for v in pd['vis'][:12])}",
                "",
                pd["explanation"],
                "",
                f"- **LabVIEW APIs:** {', '.join(pd['labview_apis']) or '—'}",
                f"- **Extracted Resources / Addresses:** {', '.join(f'`{r}`' for r in pd['resources'][:14]) or 'None decoded'}",
                f"- **Typical Sequence:** {' → '.join(pd['typical_sequence'])}",
                "- **Bench Debug Tips:**",
            ]
            for tip in pd["debug_tips"]:
                md.append(f"  - {tip}")
            md.append("")
    else:
        md += ["No hardware communication buses were detected across the scanned files.", ""]

    if inst_agg:
        md += ["### Detected Instruments / Hardware Devices", "| Device | Evidence |", "|---|---|"]
        for dv, ev in inst_agg.items():
            md.append(f"| **{dv}** | {', '.join(f'`{x}`' for x in ev[:4])} |")
        md.append("")

    md += ["## 4. Per-VI Documentation", ""]
    for en in entries:
        vi = en["vi"]
        vian = en["vian"]
        sp = en["spag"]
        ex = vi.get("execution") or {}
        inv = vi.get("subvi_inventory") or {}
        cc = vi.get("subvi_call_counts") or {}
        imp_n = en["impact_node"]

        md += [
            f'<a id="{en["slug"]}"></a>',
            f"## {en['name']}",
            "",
            "| Property | Value |",
            "|---|---|",
            f"| Relative Path | `{en['rel_path']}` |",
            f"| Size | {vi.get('size_bytes',0):,} bytes |",
            f"| LabVIEW Version | `{vi.get('labview_version','?')}` |",
            f"| Saved Revisions (`HIST`) | {ex.get('revision_count') if ex.get('revision_count') is not None else '—'} |",
            f"| Password Locked | {'Yes' if vi.get('password_protected') else 'No'} |",
            f"| Architecture | {(vi.get('architecture') or {}).get('name','?')} ({(vi.get('architecture') or {}).get('confidence',0)}%) |",
            f"| Complexity | {ex.get('complexity_score',0)}/100 ({ex.get('complexity_tier','')}) |",
            f"| Spaghetti Debt | {sp.get('score',0)}/100 ({sp.get('tier','')}) |",
            f"| VI Analyzer | **`{vian['grade']}` ({vian['score']}/100)** — {vian['counts']['fail']} fail, {vian['counts']['warn']} warn, {vian['counts']['pass']} pass |",
            f"| Express VI UUIDs | {len(inv.get('express_vis') or [])} |",
            "",
        ]
        if vi.get("description"):
            md += [f"**Description:** {vi['description']}", ""]
        if vi.get("fp_controls"):
            md += [f"**Front Panel Controls ({len(vi['fp_controls'])}):** " + ", ".join(f"`{c}`" for c in vi["fp_controls"][:30]), ""]
        if vi.get("enums"):
            md.append("**Enums (VCTP):**")
            for ev in vi["enums"]:
                md.append(f"- `{ev.get('name','Enum')}` ({len(ev.get('values') or [])}): " + ", ".join(f"`{x}`" for x in (ev.get("values") or [])))
            md.append("")
        if vi.get("typed_signals"):
            md += [
                "**Typed Signals (top 30):** " + ", ".join(f"`{s['name']}` ({s['type']})" for s in vi["typed_signals"][:30]),
                "",
            ]
        sv_list = inv.get("subvis") or []
        md.append(f"**SubVIs Called ({len(sv_list)}):** " + (", ".join(f"`{s}` (×{cc.get(s,1)})" if cc.get(s,1) > 1 else f"`{s}`" for s in sv_list) or "None"))
        if imp_n:
            md.append(f"**Called By (Direct):** " + (", ".join(f"`{x}`" for x in (imp_n.get("direct_callers") or [])) or "None (top-level or orphan)"))
            md.append(f"**Called By (Indirect):** " + (", ".join(f"`{x}`" for x in (imp_n.get("indirect_callers") or [])) or "None"))
        md.append("")

        # Instrument sequence + steps
        md += ["### Instrument Communication Flow", "```mermaid", en["inst_mermaid"], "```", ""]
        for pr in (en["inst"].get("protocols") or []):
            md.append(f"- **{pr['name']}** — Resources: {', '.join(f'`{r}`' for r in (pr.get('resources') or [])) or '—'}")
            if pr.get("steps"):
                md += ["  | Step | Evidence |", "  |---|---|"]
                for st in pr["steps"]:
                    md.append(f"  | {st['step']} | {'; '.join(st['evidence'][:2]).replace('|','/')} |")
        md.append("")

        # Execution flowchart
        md += ["### Execution Flowchart", "```mermaid", en["exec_mermaid"], "```", ""]
        md.append("### 5-Stage Code Flow Explanation")
        for st in (vi.get("code_walkthrough") or []):
            md.append(f"- **{st['stage']}:** {st['detail']}")
        md.append("")
        if vi.get("bd_comments"):
            md.append("### Block Diagram Author Comments")
            for cm in vi["bd_comments"]:
                md.append(f"> {cm}")
            md.append("")

        fw = [c for c in vian["checks"] if c["status"] in ("fail", "warn")]
        if fw:
            md += ["### VI Analyzer Issues (Fail / Warn)", "| Rule | Status | Test | Finding | Recommended Fix |", "|---|---|---|---|---|"]
            for c in fw:
                md.append(f"| `{c['id']}` | {c['status'].upper()} | {c['test']} | {c['finding'].replace('|','/')} | {c['recommendation'].replace('|','/')} |")
            md.append("")

        if en["refactor"]:
            md.append("### Top Refactoring Actions")
            for p in en["refactor"][:8]:
                md.append(f"- **[{p['priority']}] {p['title']}** — {p['action']}")
            md.append("")

    md += [
        "## 5. Limitations & Notes",
        "- Documentation is generated purely from NI `RSRC`, `LIvi`/`LIbd`, `VCTP`, `BDHb`, `FPHb`, `STRG`, and `HIST` binary sections (zero LabVIEW license required, read-only).",
        "- Unnamed wires, exact case-frame routing, and binary numeric constants (e.g. an I32 `502` without a label) require NI `CreateComparisonReport` snippets or LabVIEW VI Scripting for wire-level certainty.",
    ]
    if failed:
        md += ["", "### Files That Failed to Parse"]
        for fl in failed:
            md.append(f"- `{fl['file']}` — {fl['error']}")

    md_name = f"{stem}_DOCUMENTATION.md" if single_mode else "PROJECT_DOCUMENTATION.md"
    html_name = f"{stem}_DOCUMENTATION.html" if single_mode else "PROJECT_DOCUMENTATION.html"
    md_path = out_dir / md_name
    html_path = out_dir / html_name
    md_text = "\n".join(md)
    md_path.write_text(md_text, encoding="utf-8")

    # ---------------- HTML (self-contained, sticky sidebar + live search, @media print) ----------------
    e = html.escape
    toc_links = "".join(
        f'<a class="toc-vi" data-name="{e(en["name"].lower())}" href="#{e(en["slug"])}">{e(en["name"])} <span class="g">{e(en["vian"]["grade"])}</span></a>'
        for en in entries
    )
    proto_cards = "".join(
        f'<div class="card"><h3>{e(pn)}</h3>'
        f'<div class="muted">Physical: {e(pd["physical_layer"])} · Used by {len(pd["vis"])} VI(s)</div>'
        f'<p>{e(pd["explanation"])}</p>'
        f'<div><b>LabVIEW APIs:</b> ' + "".join(f'<span class="chip">{e(a)}</span>' for a in pd["labview_apis"]) + '</div>'
        f'<div style="margin-top:6px"><b>Resources:</b> ' + ("".join(f'<span class="chip">{e(r)}</span>' for r in pd["resources"][:12]) or '<span class="muted">None decoded</span>') + '</div>'
        f'<div style="margin-top:6px"><b>Typical Sequence:</b> {e(" → ".join(pd["typical_sequence"]))}</div>'
        f'<ul>' + "".join(f'<li>{e(t)}</li>' for t in pd["debug_tips"]) + '</ul></div>'
        for pn, pd in proto_agg.items()
    ) or '<div class="card muted">No hardware buses detected.</div>'

    inst_tbl = (
        '<table><tr><th>Device / Instrument</th><th>Evidence</th></tr>'
        + "".join(f'<tr><td><b>{e(dv)}</b></td><td>{"".join(f"<span class=chip>{e(x)}</span>" for x in ev[:4])}</td></tr>' for dv, ev in inst_agg.items())
        + '</table>'
    ) if inst_agg else '<div class="muted">No specific device keywords detected.</div>'

    vi_sections = []
    for en in entries:
        vi = en["vi"]
        vian = en["vian"]
        sp = en["spag"]
        ex = vi.get("execution") or {}
        inv = vi.get("subvi_inventory") or {}
        cc = vi.get("subvi_call_counts") or {}
        imp_n = en["impact_node"]
        icon_html = f'<img class="vi-icon" src="{vi["icon_data_url"]}" alt="icon"/>' if vi.get("icon_data_url") else '<div class="vi-icon ph">VI</div>'
        enums_html = "".join(
            f'<div style="margin:4px 0"><code>{e(ev.get("name","Enum"))}</code> ({len(ev.get("values") or [])}): '
            + "".join(f'<span class="chip">{e(x)}</span>' for x in (ev.get("values") or [])[:25]) + '</div>'
            for ev in (vi.get("enums") or [])
        ) or '<span class="muted">None</span>'
        sv_html = "".join(
            f'<span class="chip">{e(s)}{f" (×{cc[s]})" if cc.get(s,1)>1 else ""}</span>'
            for s in (inv.get("subvis") or [])
        ) or '<span class="muted">Self-contained</span>'
        callers_html = ""
        if imp_n:
            callers_html = (
                f'<div><b>Direct Callers:</b> ' + ("".join(f'<span class="chip">{e(x)}</span>' for x in (imp_n.get("direct_callers") or [])) or '<span class="muted">None</span>') + '</div>'
                f'<div><b>Indirect Callers:</b> ' + ("".join(f'<span class="chip">{e(x)}</span>' for x in (imp_n.get("indirect_callers") or [])) or '<span class="muted">None</span>') + '</div>'
            )
        walk_html = "".join(f'<li><b>{e(st["stage"])}:</b> {e(st["detail"])}</li>' for st in (vi.get("code_walkthrough") or []))
        vian_rows = "".join(
            f'<tr><td><code>{e(c["id"])}</code></td><td><span class="st-{c["status"]}">{e(c["status"].upper())}</span></td><td><b>{e(c["test"])}</b></td><td>{e(c["finding"])}</td><td>{e(c["recommendation"])}</td></tr>'
            for c in vian["checks"] if c["status"] in ("fail", "warn")
        ) or '<tr><td colspan="5" class="muted">All checks passed.</td></tr>'
        ref_html = "".join(f'<li><b>[{e(p["priority"])}] {e(p["title"])}</b> — {e(p["action"])}</li>' for p in en["refactor"][:8]) or '<li class="muted">No urgent refactoring.</li>'
        vi_sections.append(f"""
<section class="vi-sec" id="{e(en['slug'])}">
  <div class="vi-hdr">{icon_html}<div><h2>{e(en['name'])}</h2><div class="muted">{e(en['rel_path'])} · LV {e(vi.get('labview_version','?'))} · {vi.get('size_bytes',0):,} B · Rev #{e(str(ex.get('revision_count','—')))} · Health {e(vian['grade'])} ({vian['score']}/100) · Spaghetti {sp.get('score',0)}/100</div></div></div>
  {f'<p>{e(vi["description"])}</p>' if vi.get('description') else ''}
  <div class="grid2">
    <div class="subcard"><h3>Execution Flowchart</h3>{en['exec_svg']}</div>
    <div class="subcard"><h3>Instrument Communication Flow</h3>{en['inst_svg']}</div>
  </div>
  <div class="subcard"><h3>5-Stage Code Flow Explanation</h3><ul>{walk_html}</ul></div>
  <div class="grid2">
    <div class="subcard"><h3>Controls &amp; Enums</h3><div><b>Controls ({len(vi.get('fp_controls') or [])}):</b> {''.join(f'<span class="chip">{e(x)}</span>' for x in (vi.get('fp_controls') or [])[:24]) or '<span class="muted">None</span>'}</div><div style="margin-top:6px"><b>Enums:</b>{enums_html}</div></div>
    <div class="subcard"><h3>SubVIs &amp; Callers</h3><div><b>Calls ({len(inv.get('subvis') or [])}):</b> {sv_html}</div>{callers_html}</div>
  </div>
  <div class="subcard"><h3>VI Analyzer Issues (Fail / Warn)</h3><table><tr><th>Rule</th><th>Status</th><th>Test</th><th>Finding</th><th>Fix</th></tr>{vian_rows}</table></div>
  <div class="subcard"><h3>Top Refactoring Actions</h3><ul>{ref_html}</ul></div>
</section>""")

    imp_kpi = ""
    imp_svg_block = ""
    if impact:
        sm = impact["summary"]
        imp_kpi = (
            f'<div><b>{sm["entry_vis"]}</b>Entry VIs</div>'
            f'<div><b>{sm["orphan_vis"]}</b>Orphan VIs</div>'
            f'<div><b>{sm["edges"]}</b>Call Links</div>'
            f'<div><b>{sm["missing_count"]}</b>Missing Deps</div>'
            f'<div><b>{sm["cycles_count"]}</b>Cycles</div>'
        )
        imp_svg_block = f'<section id="dep-map" class="card"><h2>Project Dependency Map</h2>{impact["graph_svg"]}</section>'

    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{e(doc_title)}</title>
<style>
  *{{box-sizing:border-box}}
  body{{margin:0;font-family:'Segoe UI',system-ui,sans-serif;background:#050914;color:#e2e8f0;display:flex;min-height:100vh}}
  aside{{width:280px;flex:0 0 280px;position:sticky;top:0;height:100vh;overflow:auto;background:#0a1224;border-right:1px solid #1e3a5f;padding:14px}}
  aside input{{width:100%;padding:7px 9px;border-radius:8px;border:1px solid #334155;background:#050914;color:#e2e8f0;margin:8px 0;font-size:.82rem}}
  aside a{{display:flex;justify-content:space-between;color:#cbd5e1;text-decoration:none;padding:5px 6px;border-radius:6px;font-size:.8rem;margin:2px 0}}
  aside a:hover{{background:#172554;color:#67e8f9}}
  aside .g{{font-weight:700;color:#67e8f9;font-size:.72rem}}
  main{{flex:1;min-width:0;padding:22px;max-width:1280px}}
  .top{{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #1e3a5f;padding-bottom:12px;margin-bottom:16px;gap:12px;flex-wrap:wrap}}
  h1{{margin:0;font-size:1.5rem;color:#67e8f9}} h2{{margin:0 0 8px;color:#67e8f9;font-size:1.15rem}} h3{{margin:0 0 6px;color:#a5f3fc;font-size:.92rem}}
  .btn{{background:#0284c7;color:#fff;border:0;border-radius:8px;padding:8px 14px;font-weight:700;cursor:pointer}}
  .kpi{{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin:12px 0}}
  .kpi div{{background:#0f172a;border:1px solid #1e3a5f;border-radius:10px;padding:10px;text-align:center}}
  .kpi b{{display:block;font-size:1.2rem;color:#67e8f9}}
  .card,.vi-sec{{background:#0c1426;border:1px solid #1e3a5f;border-radius:14px;padding:16px;margin-bottom:16px}}
  .subcard{{background:#060d1c;border:1px solid #1e293b;border-radius:10px;padding:12px;margin-top:10px;overflow:auto}}
  .grid2{{display:grid;grid-template-columns:1fr 1fr;gap:12px}}
  .vi-hdr{{display:flex;gap:12px;align-items:center;margin-bottom:8px}}
  .vi-icon{{width:48px;height:48px;border-radius:8px;background:#fff;image-rendering:pixelated;border:1px solid #334155;flex:0 0 auto}}
  .vi-icon.ph{{display:grid;place-items:center;background:#1e293b;color:#67e8f9;font-weight:700}}
  .chip{{display:inline-block;padding:2px 7px;margin:2px;border-radius:5px;background:#1e293b;color:#e2e8f0;font:.74rem Consolas,monospace}}
  .muted{{color:#94a3b8;font-size:.82rem}}
  table{{width:100%;border-collapse:collapse;font-size:.8rem;margin-top:6px}}
  th,td{{border:1px solid #24344e;padding:6px 8px;text-align:left;vertical-align:top}}
  th{{background:#12203a;color:#67e8f9}}
  .st-fail{{color:#fca5a5;font-weight:700}} .st-warn{{color:#fde68a;font-weight:700}}
  @media(max-width:920px){{body{{display:block}} aside{{width:100%;height:auto;position:static}} .grid2{{grid-template-columns:1fr}}}}
  @media print{{
    aside,.btn{{display:none!important}}
    body,main,.card,.vi-sec,.subcard,.kpi div{{background:#fff!important;color:#0f172a!important;border-color:#cbd5e1!important}}
    h1,h2,h3,.kpi b{{color:#0f172a!important}}
    .vi-sec{{page-break-before:always}}
  }}
</style>
</head>
<body>
<aside>
  <b style="color:#67e8f9">Documentation Index</b>
  <input id="tocQ" placeholder="Search VI name…" oninput="filterToc()" />
  <a href="#overview">Overview</a>
  {('<a href="#dep-map">Dependency Map</a>' if impact else '')}
  <a href="#inst-guide">Instrument Guide</a>
  <div style="margin-top:8px;font-size:.7rem;color:#94a3b8;text-transform:uppercase">VIs ({len(entries)})</div>
  {toc_links}
</aside>
<main>
  <div class="top">
    <div><h1>{e(doc_title)}</h1><div class="muted">Generated {e(gen_ts)} · LabVIEW Diff Studio v7 · Source: {e(str(root_dir))}</div></div>
    <button class="btn" onclick="window.print()">Print / Save PDF</button>
  </div>
  <section id="overview" class="card">
    <h2>Project Overview</h2>
    <div class="kpi">
      <div><b>{len(entries)}</b>Files</div>
      <div><b>{e(_grade(avg_health))} ({avg_health})</b>Avg Health</div>
      <div><b>{len(proto_agg)}</b>Protocols</div>
      <div><b>{len(inst_agg)}</b>Devices</div>
      {imp_kpi}
    </div>
  </section>
  {imp_svg_block}
  <section id="inst-guide" class="card">
    <h2>Instrument &amp; Protocol Guide</h2>
    {proto_cards}
    <h3>Detected Devices / Instruments</h3>
    {inst_tbl}
  </section>
  {"".join(vi_sections)}
</main>
<script>
function filterToc(){{
  const q = document.getElementById('tocQ').value.toLowerCase();
  document.querySelectorAll('.toc-vi').forEach(a => {{
    a.style.display = (!q || a.dataset.name.includes(q)) ? 'flex' : 'none';
  }});
}}
</script>
</body>
</html>"""
    html_path.write_text(html_doc, encoding="utf-8")

    return {
        "ok": True,
        "out_dir": str(out_dir),
        "md_path": str(md_path),
        "html_path": str(html_path),
        "md_bytes": md_path.stat().st_size,
        "html_bytes": html_path.stat().st_size,
        "vi_count": len(entries),
        "failed": failed,
        "elapsed_s": round(time.time() - t0, 2),
        "summary": {
            "avg_health": avg_health,
            "avg_grade": _grade(avg_health),
            "protocols": {k: len(v["vis"]) for k, v in proto_agg.items()},
            "instruments": list(inst_agg.keys()),
        },
    }
