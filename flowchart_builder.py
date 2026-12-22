"""Pure-Python SVG Flowchart & SubVI Call-Graph Generator for LabVIEW Diff Studio v3.

Produces crisp, 100% offline inline SVGs (zero external CDN needed) showing:
  1. Execution Flowchart for VI-A and VI-B (with diff status highlighting)
  2. Unified SubVI / TypeDef / Library / DLL Call Graph
  3. Mermaid flowchart text (for Markdown PR export)
"""

from __future__ import annotations

import html
from typing import Any, Dict, List, Set, Tuple

_PALETTE = {
    "same": ("#1e293b", "#38bdf8", "#e2e8f0", "#94a3b8"),      # fill, stroke, title, sub
    "added": ("#052e16", "#22c55e", "#dcfce7", "#86efac"),
    "removed": ("#3b0a14", "#f43f5e", "#ffe4e6", "#fda4af"),
    "modified": ("#3a2504", "#f59e0b", "#fef3c7", "#fcd34d"),
    "loop": ("#0c1628", "#6366f1", "#c7d2fe", "#94a3b8"),
    "root": ("#0e243d", "#22d3ee", "#ecfeff", "#a5f3fc"),
}


def _esc(text: str, max_len: int = 44) -> str:
    s = str(text or "").strip()
    if len(s) > max_len:
        s = s[: max_len - 1] + "…"
    return html.escape(s)


def _node_box(
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    lines: List[str],
    status: str = "same",
    badge: str = "",
    dashed: bool = False,
) -> str:
    fill, stroke, tcol, scol = _PALETTE.get(status, _PALETTE["same"])
    dash = ' stroke-dasharray="6,4"' if dashed or status == "removed" else ""
    parts = [
        f'<g>',
        f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="10" '
        f'fill="{fill}" stroke="{stroke}" stroke-width="1.8"{dash}/>',
        f'<text x="{x + 14:.1f}" y="{y + 21:.1f}" fill="{tcol}" font-size="12.5" '
        f'font-weight="700" font-family="Segoe UI, system-ui, sans-serif">{_esc(title, 42)}</text>',
    ]
    if badge:
        bw = max(36, len(badge) * 6.3 + 12)
        bx = x + w - bw - 10
        parts.append(
            f'<rect x="{bx:.1f}" y="{y + 8:.1f}" width="{bw:.1f}" height="18" rx="9" '
            f'fill="{stroke}" fill-opacity="0.22" stroke="{stroke}" stroke-width="0.9"/>'
            f'<text x="{bx + bw / 2:.1f}" y="{y + 20.5:.1f}" fill="{tcol}" font-size="9.5" '
            f'font-weight="700" text-anchor="middle" font-family="Segoe UI, system-ui, sans-serif">{_esc(badge, 18)}</text>'
        )
    ly = y + 39
    for ln in lines[:4]:
        parts.append(
            f'<text x="{x + 14:.1f}" y="{ly:.1f}" fill="{scol}" font-size="10.8" '
            f'font-family="Consolas, Segoe UI, monospace">{_esc(ln, 54)}</text>'
        )
        ly += 15
    parts.append("</g>")
    return "\n".join(parts)


def _arrow(x1: float, y1: float, x2: float, y2: float, color: str = "#64748b", label: str = "") -> str:
    s = (
        f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
        f'stroke="{color}" stroke-width="1.6" marker-end="url(#lvArr)"/>'
    )
    if label:
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2 - 4
        s += (
            f'<text x="{mx:.1f}" y="{my:.1f}" fill="#94a3b8" font-size="9.5" '
            f'text-anchor="middle" font-family="Segoe UI, sans-serif">{_esc(label, 24)}</text>'
        )
    return s


def _pick_state_enum(vi: Dict[str, Any]) -> Dict[str, Any] | None:
    enums = vi.get("enums") or []
    for e in enums:
        nm = (e.get("name") or "").lower()
        vals = e.get("values") or []
        if ("state" in nm or "mode" in nm or "step" in nm) and len(vals) >= 2:
            return e
    for e in enums:
        vals = e.get("values") or []
        if any(v.lower() in ("init", "initialize", "idle", "stop", "exit", "shutdown", "measure", "error") for v in vals):
            return e
    return enums[0] if enums else None


def _status_for_set(items_this: List[str], items_other: Set[str], side: str) -> str:
    st = set(items_this)
    if st == items_other:
        return "same"
    if side == "b":
        if st - items_other and not (items_other - st):
            return "added"
        return "modified" if st and items_other else ("added" if st else "removed")
    else:
        if st - items_other and not (items_other - st):
            return "removed"
        return "modified" if st and items_other else ("removed" if st else "added")


def build_execution_flowchart_svg(
    vi: Dict[str, Any],
    other: Dict[str, Any] | None = None,
    side: str = "a",
) -> str:
    """Render a detailed vertical execution flowchart SVG for one VI, color-coded against `other`."""
    w = 460
    x_pad = 24
    bw = w - 2 * x_pad
    cx = w / 2
    elems: List[str] = []
    y = 18

    arch = vi.get("architecture") or {}
    arch_name = arch.get("name", "Standard Dataflow VI")
    arch_conf = arch.get("confidence", 0)
    other_arch = (other or {}).get("architecture", {}).get("name", arch_name)

    # Title banner
    exec_info = vi.get("execution") or {}
    rev_txt = f"Rev {exec_info.get('revision_count', '?')}" if exec_info.get("revision_count") is not None else ""
    cplx = exec_info.get("complexity_tier", "")
    sub_hdr = f"LV {vi.get('labview_version', '?')} · {arch_name} ({arch_conf}%)" + (f" · {rev_txt}" if rev_txt else "")
    elems.append(
        _node_box(
            x_pad, y, bw, 60,
            f"START · {vi.get('filename', 'VI')}",
            [sub_hdr, f"BD: {exec_info.get('bd_unpacked_bytes', 0):,} B unpacked · Complexity: {cplx or 'N/A'}"],
            status="root",
            badge="LOCKED" if vi.get("password_protected") else ("VI-B" if side == "b" else "VI-A"),
        )
    )
    y += 60
    elems.append(_arrow(cx, y, cx, y + 22))
    y += 22

    # Stage 1: Inputs, Typedefs & Controls
    fp_this = vi.get("fp_controls") or []
    fp_other = set((other or {}).get("fp_controls") or [])
    ctls_this = (vi.get("subvi_inventory") or {}).get("controls_typedefs") or []
    ctls_other = set(((other or {}).get("subvi_inventory") or {}).get("controls_typedefs") or [])
    in_st = "same" if (set(fp_this) == fp_other and set(ctls_this) == ctls_other) else "modified"
    if not other:
        in_st = "same"
    in_lines = []
    if fp_this:
        in_lines.append("Controls: " + ", ".join(fp_this[:5]) + (f" (+{len(fp_this)-5})" if len(fp_this) > 5 else ""))
    if ctls_this:
        in_lines.append("TypeDefs: " + ", ".join(ctls_this[:2]))
    tc = vi.get("type_counts") or {}
    if tc:
        top_types = ", ".join(f"{k}:{v}" for k, v in list(tc.items())[:5])
        in_lines.append(f"Types: {top_types}")
    if not in_lines:
        in_lines.append("No front-panel controls decoded")
    ih = 36 + len(in_lines[:3]) * 16 + 10
    elems.append(_node_box(x_pad, y, bw, ih, "1. Inputs, Controls & TypeDefs", in_lines, status=in_st, badge=f"{len(fp_this)} UI"))
    y += ih
    elems.append(_arrow(cx, y, cx, y + 22))
    y += 22

    # Stage 2: Main Architecture Loop / State Machine
    arch_st = "same" if (not other or arch_name == other_arch) else ("added" if side == "b" else "modified")
    is_loop = any(k in arch_name.lower() for k in ("state", "qmh", "dqmh", "actor", "producer", "event", "jki"))
    st_enum = _pick_state_enum(vi)
    other_states: Set[str] = set()
    if other:
        oe = _pick_state_enum(other)
        if oe:
            other_states = set(oe.get("values") or [])

    if st_enum and st_enum.get("values"):
        vals = list(st_enum["values"])[:10]
        cols = 2 if len(vals) >= 4 else 1
        rows_n = (len(vals) + cols - 1) // cols
        loop_h = 56 + rows_n * 34 + 14
        loop_x, loop_w = x_pad, bw
        elems.append(
            f'<rect x="{loop_x}" y="{y}" width="{loop_w}" height="{loop_h}" rx="12" '
            f'fill="{_PALETTE["loop"][0]}" stroke="{_PALETTE[arch_st][1]}" stroke-width="2" stroke-dasharray="8,3"/>'
        )
        elems.append(
            f'<text x="{loop_x + 14}" y="{y + 21}" fill="{_PALETTE["loop"][2]}" font-size="12" font-weight="700" '
            f'font-family="Segoe UI, sans-serif">2. LOOP · {_esc(arch_name, 30)} [{_esc(st_enum.get("name", "Enum"), 20)}]</text>'
        )
        sy = y + 36
        cell_w = (loop_w - 38) / cols
        for idx, sv in enumerate(vals):
            r_i, c_i = divmod(idx, cols)
            sx = loop_x + 14 + c_i * (cell_w + 10)
            cy = sy + r_i * 34
            if other and other_states:
                if sv not in other_states:
                    cst = "added" if side == "b" else "removed"
                else:
                    cst = "same"
            else:
                cst = "same"
            fcol, scol, tcol, _ = _PALETTE[cst]
            dash = ' stroke-dasharray="4,3"' if cst == "removed" else ""
            elems.append(
                f'<rect x="{sx:.1f}" y="{cy:.1f}" width="{cell_w:.1f}" height="26" rx="6" '
                f'fill="{fcol}" stroke="{scol}" stroke-width="1.3"{dash}/>'
                f'<text x="{sx + 10:.1f}" y="{cy + 17:.1f}" fill="{tcol}" font-size="10.8" font-weight="600" '
                f'font-family="Consolas, monospace">{idx + 1}. {_esc(sv, 24)}</text>'
            )
        y += loop_h
    else:
        ev_lines = (arch.get("evidence") or ["Linear / event dataflow execution"])[:2]
        if is_loop:
            ev_lines.append("Iterative loop structure (While / Event / Queue)")
        elems.append(
            _node_box(
                x_pad, y, bw, 36 + len(ev_lines) * 16 + 10,
                f"2. Execution Engine · {arch_name}",
                ev_lines,
                status=arch_st,
                badge="LOOP" if is_loop else "FLOW",
            )
        )
        y += 36 + len(ev_lines) * 16 + 10

    elems.append(_arrow(cx, y, cx, y + 22))
    y += 22

    # Stage 3: Hardware, Protocols & I/O
    p_this = [p["protocol"] for p in (vi.get("protocols") or [])]
    p_other = set(p["protocol"] for p in ((other or {}).get("protocols") or []))
    p_st = "same" if not other else _status_for_set(p_this, p_other, side)
    cats = vi.get("categories") or {}
    io_lines = []
    if p_this:
        io_lines.append("Protocols: " + " | ".join(p_this[:3]))
    else:
        io_lines.append("Pure software / UI / computation (no HW bus detected)")
    if cats.get("scpi_commands"):
        io_lines.append("SCPI: " + ", ".join(cats["scpi_commands"][:4]))
    if cats.get("visa_resources"):
        io_lines.append("VISA/TCP: " + ", ".join(cats["visa_resources"][:3]))
    if cats.get("modbus_refs"):
        io_lines.append("Modbus: " + ", ".join(cats["modbus_refs"][:4]))
    ih3 = 36 + min(4, len(io_lines)) * 16 + 10
    elems.append(_node_box(x_pad, y, bw, ih3, "3. Protocols & Hardware I/O", io_lines, status=p_st, badge=f"{len(p_this)} BUS"))
    y += ih3
    elems.append(_arrow(cx, y, cx, y + 22))
    y += 22

    # Stage 4: Connected SubVIs & DLL Calls
    inv = vi.get("subvi_inventory") or {}
    o_inv = (other or {}).get("subvi_inventory") or {}
    sv_this = inv.get("subvis") or []
    sv_other = set(o_inv.get("subvis") or [])
    dll_this = inv.get("dlls") or []
    dll_other = set(o_inv.get("dlls") or [])
    call_counts = vi.get("subvi_call_counts") or {}
    sv_st = "same" if not other else _status_for_set(sv_this + dll_this, sv_other | dll_other, side)
    sv_lines = []
    for name in sv_this[:4]:
        cnt = call_counts.get(name, 1)
        mark = ""
        if other:
            mark = " [+NEW]" if name not in sv_other and side == "b" else (" [-DEL]" if name not in sv_other and side == "a" else "")
        sv_lines.append(f"• {name}" + (f" (×{cnt})" if cnt > 1 else "") + mark)
    if len(sv_this) > 4:
        sv_lines.append(f"… +{len(sv_this) - 4} more SubVI(s)")
    if dll_this:
        sv_lines.append("DLLs: " + ", ".join(dll_this[:2]))
    if not sv_lines:
        sv_lines.append("Self-contained VI (0 external SubVIs / DLLs)")
    ih4 = 36 + min(4, len(sv_lines)) * 16 + 10
    elems.append(_node_box(x_pad, y, bw, ih4, "4. SubVI & Native DLL Calls", sv_lines, status=sv_st, badge=f"{len(sv_this)} SubVI"))
    y += ih4
    elems.append(_arrow(cx, y, cx, y + 22))
    y += 22

    # Stage 5: Error Handling, Logging & Outputs
    bd_el = vi.get("bd_elements") or []
    o_bd_el = set((other or {}).get("bd_elements") or [])
    err_st = "same" if (not other or set(bd_el) == o_bd_el) else "modified"
    end_lines = []
    has_err = any("error" in x.lower() for x in bd_el) or any("error" in x.lower() for x in sv_this)
    end_lines.append("Error Handling: " + ("Active (Error Handler / Cluster)" if has_err else "No explicit Error Handler VI detected"))
    if bd_el:
        end_lines.append("API Nodes: " + ", ".join(bd_el[:4]))
    if cats.get("file_paths"):
        end_lines.append("Files/Logs: " + ", ".join(cats["file_paths"][:3]))
    end_lines.append("END · Release handles / update indicators / return error")
    ih5 = 36 + min(4, len(end_lines)) * 16 + 10
    elems.append(_node_box(x_pad, y, bw, ih5, "5. Error Handling, Output & Cleanup", end_lines, status=err_st, badge="EXIT"))
    y += ih5 + 20

    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {y}" '
        f'style="width:100%;height:auto;max-width:{w}px;display:block;margin:0 auto">'
        f'<defs><marker id="lvArr" viewBox="0 0 10 10" refX="8" refY="5" '
        f'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        f'<path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/></marker></defs>'
        + "\n".join(elems)
        + "</svg>"
    )
    return svg


def build_call_graph_svg(vi_a: Dict[str, Any], vi_b: Dict[str, Any]) -> str:
    """Unified SubVI / TypeDef / Library / DLL wiring graph comparing VI-A and VI-B."""
    inv_a = vi_a.get("subvi_inventory") or {}
    inv_b = vi_b.get("subvi_inventory") or {}
    cc_a = vi_a.get("subvi_call_counts") or {}
    cc_b = vi_b.get("subvi_call_counts") or {}

    groups: List[Tuple[str, str, Set[str], Set[str]]] = [
        ("SubVIs", "SubVI", set(inv_a.get("subvis") or []), set(inv_b.get("subvis") or [])),
        ("TypeDefs", ".ctl", set(inv_a.get("controls_typedefs") or []), set(inv_b.get("controls_typedefs") or [])),
        ("Libraries", ".llb/.lvlib", set(inv_a.get("libraries") or []), set(inv_b.get("libraries") or [])),
        ("Native DLLs", ".dll", set(inv_a.get("dlls") or []), set(inv_b.get("dlls") or [])),
    ]

    nodes: List[Tuple[str, str, str, str]] = []  # (label, kind, status, meta)
    for _title, kind, sa, sb in groups:
        for nm in sorted(sa | sb):
            if nm in sa and nm in sb:
                ca, cb = cc_a.get(nm, 1), cc_b.get(nm, 1)
                if ca != cb:
                    nodes.append((nm, kind, "modified", f"×{ca} → ×{cb}"))
                else:
                    nodes.append((nm, kind, "same", f"×{ca}" if ca > 1 else "shared"))
            elif nm in sb:
                cb = cc_b.get(nm, 1)
                nodes.append((nm, kind, "added", f"+added (×{cb})" if cb > 1 else "+added"))
            else:
                ca = cc_a.get(nm, 1)
                nodes.append((nm, kind, "removed", f"−removed (×{ca})" if ca > 1 else "−removed"))

    nodes = nodes[:24]
    row_h = 46
    h = max(210, 44 + len(nodes) * row_h)
    w = 900
    rx, ry, rw, rh = 28, h / 2 - 44, 240, 88

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        f'style="width:100%;height:auto;display:block;margin:0 auto">',
        '<defs><marker id="cgArr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/></marker></defs>',
        _node_box(
            rx, ry, rw, rh,
            "TOP-LEVEL VI DIFF",
            [f"A: {vi_a.get('filename', 'VI-A')}", f"B: {vi_b.get('filename', 'VI-B')}"],
            status="root",
            badge=f"{len(nodes)} dep",
        ),
    ]

    if not nodes:
        parts.append(
            _node_box(360, h / 2 - 30, 480, 60, "No External Dependencies", ["Both VIs are self-contained with 0 SubVIs, TypeDefs, Libraries, or DLLs."], status="same")
        )
    else:
        nx, nw, nh = 380, 490, 36
        ny0 = 22
        for idx, (nm, kind, st, meta) in enumerate(nodes):
            ny = ny0 + idx * row_h
            fcol, scol, tcol, subcol = _PALETTE[st]
            dash = ' stroke-dasharray="5,3"' if st == "removed" else ""
            # Curved wire from root to dependency
            x1, y1 = rx + rw, ry + rh / 2
            x2, y2 = nx, ny + nh / 2
            cx1, cx2 = x1 + 55, x2 - 55
            parts.append(
                f'<path d="M {x1:.1f} {y1:.1f} C {cx1:.1f} {y1:.1f}, {cx2:.1f} {y2:.1f}, {x2:.1f} {y2:.1f}" '
                f'fill="none" stroke="{scol}" stroke-width="1.5" stroke-opacity="0.72"{dash} marker-end="url(#cgArr)"/>'
            )
            parts.append(
                f'<rect x="{nx}" y="{ny}" width="{nw}" height="{nh}" rx="8" '
                f'fill="{fcol}" stroke="{scol}" stroke-width="1.4"{dash}/>'
                f'<text x="{nx + 12}" y="{ny + 22}" fill="{tcol}" font-size="11.3" font-weight="600" '
                f'font-family="Consolas, Segoe UI, monospace">[{kind}] {_esc(nm, 42)}</text>'
                f'<text x="{nx + nw - 12}" y="{ny + 22}" fill="{subcol}" font-size="10.2" font-weight="700" '
                f'text-anchor="end" font-family="Segoe UI, sans-serif">{_esc(meta, 20)}</text>'
            )

    parts.append("</svg>")
    return "\n".join(parts)


def build_mermaid_flowchart(vi: Dict[str, Any]) -> str:
    """Build compact Mermaid flowchart syntax for Markdown PR exports."""
    fn = (vi.get("filename") or "VI").replace('"', "'")
    arch = (vi.get("architecture") or {}).get("name", "Dataflow VI").replace('"', "'")
    lines = [
        "flowchart TD",
        f'  S(["START: {fn}<br/>LV {vi.get("labview_version", "?")} · {arch}"])',
    ]
    ctrls = (vi.get("fp_controls") or [])[:4]
    lines.append(f'  IN["Inputs & Controls: {", ".join(ctrls) if ctrls else "None"}"]')
    lines.append("  S --> IN")

    st_enum = _pick_state_enum(vi)
    if st_enum and st_enum.get("values"):
        vals = list(st_enum["values"])[:8]
        prev = "IN"
        for i, v in enumerate(vals):
            nid = f"ST{i}"
            lines.append(f'  {nid}["{v.replace(chr(34), chr(39))}"]')
            lines.append(f"  {prev} --> {nid}")
            prev = nid
        last_node = prev
    else:
        lines.append(f'  ENG["Core Engine: {arch}"]')
        lines.append("  IN --> ENG")
        last_node = "ENG"

    protos = [p["protocol"] for p in (vi.get("protocols") or [])][:3]
    lines.append(f'  IO["Protocols: {", ".join(protos) if protos else "Software / UI"}"]')
    lines.append(f"  {last_node} --> IO")

    subvis = ((vi.get("subvi_inventory") or {}).get("subvis") or [])[:4]
    lines.append(f'  SV["SubVIs ({len((vi.get("subvi_inventory") or {}).get("subvis") or [])}): {", ".join(subvis) if subvis else "Self-contained"}"]')
    lines.append("  IO --> SV")
    lines.append('  END(["Error Handling & Cleanup / Exit"])')
    lines.append("  SV --> END")
    return "\n".join(lines)
