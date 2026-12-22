"""Project-Wide Impact & 'Who Calls This VI?' Blast-Radius Analyzer (LabVIEW Diff Studio v5).

Scans an entire LabVIEW project folder (pure Python, zero LabVIEW license needed!) using
`parse_labview_linker_fast()` so even 50-200 VIs with 8 MB+ legacy VIs finish in <2 seconds:
  - Complete multi-level SubVI & .ctl TypeDef dependency graph
  - Reverse Callers ('Who Calls This VI?') with Direct + Transitive Blast Radius
  - Top-Level Entry VIs, Dead / Orphan VIs, Missing SubVIs, and Circular Dependencies
  - Interactive offline SVG Project Dependency Map
"""

from __future__ import annotations

import html
import re
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from vi_parser import parse_labview_linker_fast

_UUID_VI_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.vi$", re.I)


def _find_cycles(adj: Dict[str, Set[str]]) -> List[List[str]]:
    """Detect circular SubVI dependencies (up to 15 cycles)."""
    visited: Set[str] = set()
    stack: Set[str] = set()
    path: List[str] = []
    cycles: List[List[str]] = []

    def dfs(u: str) -> None:
        if len(cycles) >= 15:
            return
        visited.add(u)
        stack.add(u)
        path.append(u)
        for v in sorted(adj.get(u, ())):
            if v not in adj:
                continue
            if v in stack:
                idx = path.index(v)
                cycles.append(path[idx:] + [v])
            elif v not in visited:
                dfs(v)
        path.pop()
        stack.remove(u)

    for node in sorted(adj.keys()):
        if node not in visited:
            dfs(node)
    return cycles


def _transitive_callers(target: str, rev_adj: Dict[str, Set[str]]) -> Tuple[List[str], List[str]]:
    """Return (direct_callers, indirect_transitive_callers) for any VI or .ctl."""
    direct = sorted(rev_adj.get(target, set()))
    seen = {target} | set(direct)
    q = deque(direct)
    indirect: List[str] = []
    while q:
        cur = q.popleft()
        for parent in sorted(rev_adj.get(cur, set())):
            if parent not in seen:
                seen.add(parent)
                indirect.append(parent)
                q.append(parent)
    return direct, indirect


def _build_project_svg(nodes: List[Dict[str, Any]], edges: List[Tuple[str, str]]) -> str:
    """Render a clean layered SVG dependency map for the top project nodes."""
    ranked = sorted(nodes, key=lambda n: -(n["blast_radius"] * 2 + n["calls_count"] + (10 if n["is_entry"] else 0)))[:24]
    keep = {n["name"] for n in ranked}
    col0 = [n for n in ranked if n["is_entry"]][:8]
    col2 = [n for n in ranked if n["kind"] == "TypeDef" or (n["calls_count"] == 0 and not n["is_entry"])][:8]
    used = {n["name"] for n in col0} | {n["name"] for n in col2}
    col1 = [n for n in ranked if n["name"] not in used][:8]

    cols = [col0, col1, col2]
    max_rows = max(1, max(len(c) for c in cols))
    h = max(240, 64 + max_rows * 50)
    w = 960
    xs = [24, 348, 672]
    bw, bh = 264, 38

    pos: Dict[str, Tuple[float, float]] = {}
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" style="width:100%;height:auto;display:block;margin:0 auto">',
        '<defs><marker id="pArr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/></marker></defs>',
        f'<text x="{xs[0]}" y="22" fill="#67e8f9" font-size="11" font-weight="700" font-family="Consolas,monospace">TOP-LEVEL ENTRY VIs ({len(col0)})</text>',
        f'<text x="{xs[1]}" y="22" fill="#c084fc" font-size="11" font-weight="700" font-family="Consolas,monospace">CORE / MID-TIER SUBVIs ({len(col1)})</text>',
        f'<text x="{xs[2]}" y="22" fill="#6ee7b7" font-size="11" font-weight="700" font-family="Consolas,monospace">LEAF SUBVIs &amp; TYPEDEFS ({len(col2)})</text>',
    ]

    for ci, col in enumerate(cols):
        for ri, n in enumerate(col):
            pos[n["name"]] = (xs[ci], 38 + ri * 50)

    for src, dst in edges:
        if src in pos and dst in pos and src in keep and dst in keep:
            x1, y1 = pos[src]
            x2, y2 = pos[dst]
            sx = x1 + bw if x2 >= x1 else x1
            ex = x2 if x2 >= x1 else x2 + bw
            sy, ey = y1 + bh / 2, y2 + bh / 2
            cx = (sx + ex) / 2
            parts.append(
                f'<path d="M {sx:.1f} {sy:.1f} C {cx:.1f} {sy:.1f}, {cx:.1f} {ey:.1f}, {ex:.1f} {ey:.1f}" '
                f'fill="none" stroke="#38bdf8" stroke-opacity="0.38" stroke-width="1.3" marker-end="url(#pArr)"/>'
            )

    for ci, col in enumerate(cols):
        for n in col:
            x, y = pos[n["name"]]
            if n["blast_radius"] >= 4:
                fill, stroke = "#3b0a14", "#f43f5e"
            elif n["kind"] == "TypeDef":
                fill, stroke = "#052e16", "#22c55e"
            elif n["is_entry"]:
                fill, stroke = "#0e243d", "#22d3ee"
            else:
                fill, stroke = "#1e1b4b", "#a855f7"
            lbl = n["name"] if len(n["name"]) <= 28 else n["name"][:27] + "…"
            meta = f"Callers:{n['blast_radius']} · Calls:{n['calls_count']} · {n['size_kb']} KB"
            parts.append(
                f'<rect x="{x}" y="{y}" width="{bw}" height="{bh}" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'
                f'<text x="{x + 10}" y="{y + 16}" fill="#f1f5f9" font-size="11" font-weight="700" font-family="Consolas,monospace">{html.escape(lbl)}</text>'
                f'<text x="{x + 10}" y="{y + 30}" fill="#94a3b8" font-size="9.5" font-family="Segoe UI,sans-serif">{html.escape(meta)}</text>'
            )

    parts.append("</svg>")
    return "\n".join(parts)


def analyze_project_impact(folder_path: str | Path, max_files: int = 200) -> Dict[str, Any]:
    """Scan a LabVIEW project folder and build full caller blast-radius & dependency graph."""
    root = Path(folder_path)
    if not root.is_dir():
        return {"ok": False, "error": f"Directory not found: {folder_path}"}

    files = sorted(
        [f for f in root.rglob("*") if f.is_file() and f.suffix.lower() in (".vi", ".ctl", ".vit", ".ctt")],
        key=lambda p: (len(p.parts), p.name.lower()),
    )[:max_files]
    if not files:
        return {"ok": False, "error": "No .vi / .ctl files found in that folder."}

    local_by_lower: Dict[str, str] = {}
    rel_paths: Dict[str, str] = {}
    parsed_meta: Dict[str, Dict[str, Any]] = {}

    for f in files:
        name = f.name
        local_by_lower[name.lower()] = name
        rel_paths[name] = str(f.relative_to(root)).replace("\\", "/")

    adj: Dict[str, Set[str]] = {f.name: set() for f in files}
    rev_adj: Dict[str, Set[str]] = {f.name: set() for f in files}
    missing_refs: Dict[str, Set[str]] = {}
    edges: List[Tuple[str, str]] = []

    for f in files:
        try:
            r = parse_labview_linker_fast(f)
        except Exception:
            continue
        nm = f.name
        inv = r.get("subvi_inventory") or {}
        vilib_set = {x.lower() for x in (inv.get("vilib_subvis") or [])}
        parsed_meta[nm] = {
            "lv_version": r.get("labview_version", "?"),
            "size_kb": round(r.get("size_bytes", 0) / 1024, 1),
            "bd_raw_kb": round(r.get("bd_raw_bytes", 0) / 1024, 1),
            "revisions": r.get("revision_count"),
            "express_vi_count": len(inv.get("express_vis") or []),
            "kind": "TypeDef" if f.suffix.lower() in (".ctl", ".ctt") else "VI",
            "path": str(f),
            "rel_path": rel_paths[nm],
        }
        refs = list(inv.get("subvis") or []) + list(inv.get("controls_typedefs") or [])
        for dep in refs:
            low = dep.lower()
            if _UUID_VI_RE.match(dep) or low == nm.lower():
                continue
            if low in local_by_lower:
                target = local_by_lower[low]
                if target not in adj[nm]:
                    adj[nm].add(target)
                    rev_adj[target].add(nm)
                    edges.append((nm, target))
            elif low not in vilib_set and not low.startswith(("ni_", "lv_", "simple error handler")):
                missing_refs.setdefault(dep, set()).add(nm)

    cycles = _find_cycles(adj)
    nodes: List[Dict[str, Any]] = []
    for nm, meta in parsed_meta.items():
        direct, indirect = _transitive_callers(nm, rev_adj)
        calls = sorted(adj.get(nm, set()))
        blast = len(direct) + len(indirect)
        is_entry = len(direct) == 0 and len(calls) > 0 and meta["kind"] == "VI"
        is_orphan = len(direct) == 0 and len(calls) == 0
        nodes.append({
            "name": nm,
            "kind": meta["kind"],
            "rel_path": meta["rel_path"],
            "path": meta["path"],
            "lv_version": meta["lv_version"],
            "size_kb": meta["size_kb"],
            "bd_raw_kb": meta["bd_raw_kb"],
            "revisions": meta["revisions"],
            "express_vi_count": meta["express_vi_count"],
            "calls": calls,
            "calls_count": len(calls),
            "direct_callers": direct,
            "indirect_callers": indirect,
            "blast_radius": blast,
            "is_entry": is_entry,
            "is_orphan": is_orphan,
        })

    nodes.sort(key=lambda n: (-n["blast_radius"], -n["calls_count"], n["name"].lower()))
    missing_list = [
        {"dependency": dep, "referenced_by": sorted(callers)}
        for dep, callers in sorted(missing_refs.items(), key=lambda kv: -len(kv[1]))[:40]
    ]

    return {
        "ok": True,
        "folder": str(root),
        "summary": {
            "total_files": len(nodes),
            "vis": sum(1 for n in nodes if n["kind"] == "VI"),
            "typedefs": sum(1 for n in nodes if n["kind"] == "TypeDef"),
            "entry_vis": sum(1 for n in nodes if n["is_entry"]),
            "orphan_vis": sum(1 for n in nodes if n["is_orphan"]),
            "edges": len(edges),
            "missing_count": len(missing_list),
            "cycles_count": len(cycles),
        },
        "nodes": nodes,
        "missing_dependencies": missing_list,
        "cycles": cycles,
        "graph_svg": _build_project_svg(nodes, edges),
    }


def compute_change_blast_radius(report: Dict[str, Any], folder: str | Path, target_name: str) -> Dict[str, Any] | None:
    """When CONP or .ctl TypeDefs change, scan `folder` and list every caller VI affected."""
    sec_diff = report.get("section_diff") or []
    conp_chg = any(s.get("section") == "CONP" and s.get("status") != "same" for s in sec_diff)
    ctl_diff = (report.get("deep_diffs") or {}).get("controls_typedefs") or {}
    changed_ctls = list(ctl_diff.get("added") or []) + list(ctl_diff.get("removed") or [])
    is_ctl = str(target_name or "").lower().endswith((".ctl", ".ctt"))

    if not (conp_chg or changed_ctls or is_ctl):
        return None
    root = Path(folder)
    if not root.is_dir():
        return None

    reasons = []
    if conp_chg:
        reasons.append("Connector Pane (CONP) changed")
    if changed_ctls:
        reasons.append(f"TypeDef(s) changed: {', '.join(changed_ctls[:4])}")
    if is_ctl:
        reasons.append(f"Target file is a TypeDef ({target_name})")

    imp = analyze_project_impact(root)
    if not imp.get("ok"):
        return None
    by_lower = {n["name"].lower(): n for n in (imp.get("nodes") or [])}

    watch = [target_name] + changed_ctls
    seen_w: Set[str] = set()
    targets: List[Dict[str, Any]] = []
    all_affected: Set[str] = set()
    for w in watch:
        wl = str(w or "").lower()
        if not wl or wl in seen_w:
            continue
        seen_w.add(wl)
        node = by_lower.get(wl)
        if node:
            dc = list(node.get("direct_callers") or [])
            ic = list(node.get("indirect_callers") or [])
            all_affected.update(dc + ic)
            targets.append({
                "name": node["name"],
                "direct_callers": dc,
                "indirect_callers": ic,
            })

    total = len(all_affected)
    if total > 0:
        sample_names = ", ".join(sorted(all_affected)[:8])
        report.setdefault("findings", []).insert(0, {
            "severity": "critical",
            "category": "Blast Radius",
            "title": f"Connector Pane / TypeDef change affects {total} caller VI(s)",
            "detail": f"{'; '.join(reasons)} — check callers: {sample_names}{'…' if total > 8 else ''}",
        })
        if isinstance(report.get("counts"), dict):
            report["counts"]["critical"] = int(report["counts"].get("critical") or 0) + 1
    return {
        "folder": str(root),
        "reason": "; ".join(reasons),
        "targets": targets,
        "total_affected": total,
    }
