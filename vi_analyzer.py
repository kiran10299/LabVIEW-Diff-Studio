"""Pure-Python NI VI Analyzer Equivalent & Actionable Improvement Engine (LabVIEW Diff Studio v4).

Implements 24 real static checks modeled on NI LabVIEW's built-in VI Analyzer Toolkit across 5 categories:
  1. Block Diagram (complexity, error handling, password lock, modularity, call hotspots, DLLs, safety states, sync)
  2. Front Panel & UI (control bloat, TypeDef usage vs raw Enum, FP heap size, naming hygiene)
  3. Documentation (VI description quality, Block Diagram author comments, revision churn)
  4. Performance & Memory (busy-loop/wait hygiene, array/string/picture density, Source-Only separation, heap ratio)
  5. General & Portability (hardcoded IPs/paths/COM ports, SCPI/Modbus safety, legacy .llb, architecture fit)

ZERO LabVIEW license required — produces a 0-100 Health Score, Letter Grade, Category Scores,
and concrete P0/P1/P2 modification & improvisation recommendations grounded in the exact VI data!
"""

from __future__ import annotations

import re
from typing import Any, Dict, List


def _grade(score: int) -> str:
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


def analyze_vi(vi: Dict[str, Any]) -> Dict[str, Any]:
    """Run all VI Analyzer checks on a single parsed VI dict."""
    checks: List[Dict[str, str]] = []

    def add(cid: str, cat: str, test: str, status: str, priority: str, finding: str, rec: str) -> None:
        checks.append({
            "id": cid, "category": cat, "test": test,
            "status": status, "priority": priority,
            "finding": finding, "recommendation": rec,
        })

    inv = vi.get("subvi_inventory") or {}
    subvis = inv.get("subvis") or []
    ctls = inv.get("controls_typedefs") or []
    libs = inv.get("libraries") or []
    dlls = inv.get("dlls") or []
    cc = vi.get("subvi_call_counts") or {}
    enums = vi.get("enums") or []
    tc = vi.get("type_counts") or {}
    fp = vi.get("fp_controls") or []
    bd_el = vi.get("bd_elements") or []
    cmts = vi.get("bd_comments") or []
    protos = vi.get("protocols") or []
    cats = vi.get("categories") or {}
    ex = vi.get("execution") or {}
    arch = vi.get("architecture") or {}
    arch_name = arch.get("name", "Unknown")
    desc = (vi.get("description") or "").strip()

    bd_unpacked = int(ex.get("bd_unpacked_bytes") or 0)
    fp_unpacked = int(ex.get("fp_unpacked_bytes") or 0)
    rev_count = ex.get("revision_count")
    source_only = bool(ex.get("source_only"))
    locked = bool(vi.get("password_protected"))
    has_err_handler = any("error" in x.lower() for x in bd_el) or any("error" in s.lower() for s in subvis) or any("error" in (s.get("name", "")).lower() for s in (vi.get("typed_signals") or []))

    # --- 1. BLOCK DIAGRAM ---
    if bd_unpacked > 90000:
        add("BD-01", "Block Diagram", "Diagram Size / Complexity", "fail", "high",
            f"Large unpacked Block Diagram heap ({bd_unpacked:,} B) — high cognitive load & merge-conflict risk.",
            "Refactor cohesive functional blocks into reusable SubVIs (target < 40 KB unpacked per VI, fits 1 screen).")
    elif bd_unpacked > 40000:
        add("BD-01", "Block Diagram", "Diagram Size / Complexity", "warn", "medium",
            f"Moderate-large Block Diagram heap ({bd_unpacked:,} B).",
            "Group related init/measurement/logging wires into SubVIs to improve readability and unit testability.")
    else:
        add("BD-01", "Block Diagram", "Diagram Size / Complexity", "pass", "low",
            f"Compact Block Diagram heap ({bd_unpacked:,} B).",
            "Maintain single-screen diagram layout as features grow.")

    if has_err_handler:
        add("BD-02", "Block Diagram", "Error Handling Coverage", "pass", "low",
            "Error Handler / error cluster propagation detected.",
            "Ensure every error wire flows left-to-right and uses Merge Errors at parallel branches.")
    else:
        add("BD-02", "Block Diagram", "Error Handling Coverage", "fail", "high",
            "No Error Handler SubVI or error cluster signal detected — runtime faults may fail silently.",
            "Add 'error in (no error)' and 'error out' terminals, wire through a Case Structure, and handle faults via Simple Error Handler.vi or a central Logger.")

    if locked:
        add("BD-03", "Block Diagram", "Password-Protected Diagram", "warn", "medium",
            "Block Diagram is password-locked.",
            "Keep unlocked source in Git and apply passwords only in deployment/build specs so reviews, CI, and LVCompare work.")
    else:
        add("BD-03", "Block Diagram", "Password-Protected Diagram", "pass", "low",
            "Block Diagram is unlocked and reviewable.",
            "No change needed.")

    if len(subvis) == 0 and bd_unpacked > 14000:
        add("BD-04", "Block Diagram", "SubVI Modularity", "warn", "medium",
            f"0 external SubVIs despite {bd_unpacked:,} B Block Diagram (monolithic logic).",
            "Extract reusable steps (init, parse, log, safety check) into standalone SubVIs with icon + Connector Pane 4-2-2-4.")
    elif len(subvis) > 18:
        add("BD-04", "Block Diagram", "SubVI Modularity", "warn", "medium",
            f"High dependency fan-out ({len(subvis)} connected SubVIs).",
            "Bundle tightly coupled SubVIs into a cohesive `.lvlib` or `.lvclass` facade to reduce top-level coupling.")
    else:
        add("BD-04", "Block Diagram", "SubVI Modularity", "pass", "low",
            f"Balanced modularity ({len(subvis)} connected SubVI(s)).",
            "Keep using standard 4-2-2-4 connector panes for new SubVIs.")

    hotspots = [(nm, c) for nm, c in cc.items() if c >= 3]
    if hotspots:
        hs_txt = ", ".join(f"{nm} (×{c})" for nm, c in sorted(hotspots, key=lambda x: -x[1])[:4])
        add("BD-05", "Block Diagram", "Repeated SubVI Call Hotspots", "warn", "medium",
            f"SubVI(s) called ≥3 times on the same diagram: {hs_txt}.",
            "Replace duplicated SubVI chains with a For Loop / array-driven wrapper or a State Machine transition to shrink diagram clutter.")
    else:
        add("BD-05", "Block Diagram", "Repeated SubVI Call Hotspots", "pass", "low",
            "No SubVI duplication hotspot (all calls < 3×).",
            "No refactoring required.")

    if dlls:
        add("BD-06", "Block Diagram", "Native DLL / Call Library Risk", "warn", "high",
            f"Calls native library/DLL(s): {', '.join(dlls[:4])}.",
            "Verify Call Library Function Nodes run in the right thread mode ('Run in any thread' only if thread-safe), match LabVIEW bitness (32/64-bit), and wrap errors cleanly.")
    else:
        add("BD-06", "Block Diagram", "Native DLL / Call Library Risk", "pass", "low",
            "Pure G / NI APIs — no raw DLL calls detected.",
            "No change needed.")

    # Safety state check if enum looks like a state machine
    sm_enums = [e for e in enums if any(k in (e.get("name", "")).lower() for k in ("state", "mode", "step")) or len(e.get("values") or []) >= 4]
    if sm_enums:
        vals_low = [v.lower() for e in sm_enums for v in (e.get("values") or [])]
        has_stop = any(k in v for v in vals_low for k in ("stop", "exit", "quit", "cleanup", "shutdown", "close"))
        has_fault = any(k in v for v in vals_low for k in ("error", "fault", "alarm", "abort", "interlock", "estop", "e-stop", "safe"))
        if not has_stop:
            add("BD-07", "Block Diagram", "State Machine Termination & Safety", "fail", "high",
                f"State enum '{sm_enums[0].get('name')}' lacks an explicit Stop/Exit/Cleanup state.",
                "Add dedicated 'Cleanup / Safe Shutdown' and 'Exit' states so hardware handles close cleanly on abort.")
        elif not has_fault and protos:
            add("BD-07", "Block Diagram", "State Machine Termination & Safety", "fail", "high",
                f"Hardware-coupled state enum '{sm_enums[0].get('name')}' lacks an explicit Error/Fault/Interlock state.",
                "Add an 'Error / Fault Shutdown' state that disables outputs (e.g., OUTP OFF), logs error context, and halts safely.")
        else:
            add("BD-07", "Block Diagram", "State Machine Termination & Safety", "pass", "low",
                f"State enum '{sm_enums[0].get('name')}' includes clean termination/safety coverage.",
                "Verify every Case frame has a wired Default/Error transition.")
    else:
        add("BD-07", "Block Diagram", "State Machine Termination & Safety", "info", "low",
            "No State Machine enum detected.",
            "If this VI grows beyond linear steps, adopt a Typedef State Machine or QMH template.")

    has_sync = any(k in x.lower() for x in bd_el for k in ("queue", "event"))
    has_wait = any(k in x.lower() for x in bd_el for k in ("timing", "wait", "timeout"))
    if has_sync and not has_wait:
        add("BD-08", "Block Diagram", "Queue / Event Timeout Hygiene", "warn", "medium",
            "Queue/Event structures detected without explicit timeout/wait markers.",
            "Wire finite timeouts (e.g., 100–500 ms) on Dequeue/Wait and handle Panel Close? / Exit events cleanly to prevent hangs.")
    else:
        add("BD-08", "Block Diagram", "Queue / Event Timeout Hygiene", "pass", "low",
            "Synchronization / wait hygiene looks normal.",
            "No change needed.")

    # --- 2. FRONT PANEL & UI ---
    if len(fp) > 28:
        add("FP-01", "Front Panel", "Control / Indicator Density", "warn", "medium",
            f"High Front Panel label count ({len(fp)} items).",
            "Group related settings into TypeDef Clusters (e.g., Instrument_Cfg.ctl) or organize secondary views into a Tab Control.")
    else:
        add("FP-01", "Front Panel", "Control / Indicator Density", "pass", "low",
            f"Clean Front Panel item count ({len(fp)} labels).",
            "Keep critical operator indicators above the fold.")

    if enums and not ctls:
        add("FP-02", "Front Panel", "TypeDef Usage for Enums", "warn", "medium",
            f"Found {len(enums)} Enum(s) ({', '.join(e.get('name','Enum') for e in enums[:3])}) with 0 `.ctl` TypeDef links.",
            "Convert every shared Enum/Cluster into a Strict TypeDef (`.ctl`) so state/item edits propagate automatically to all SubVIs.")
    elif ctls:
        add("FP-02", "Front Panel", "TypeDef Usage for Enums", "pass", "low",
            f"Uses {len(ctls)} TypeDef control(s): {', '.join(ctls[:3])}.",
            "Prefer Strict TypeDefs for UI styling consistency and plain TypeDefs for wire-only data.")
    else:
        add("FP-02", "Front Panel", "TypeDef Usage for Enums", "info", "low",
            "No Enum or TypeDef controls detected.",
            "Use `.ctl` TypeDefs whenever clusters exceed 3 elements.")

    if fp_unpacked > 40000:
        add("FP-03", "Front Panel", "Front Panel Heap Weight", "warn", "low",
            f"Heavy unpacked Front Panel heap ({fp_unpacked:,} B).",
            "Avoid oversized embedded bitmaps, unused classic graphs, or high-density hidden decorations to speed VI load times.")
    else:
        add("FP-03", "Front Panel", "Front Panel Heap Weight", "pass", "low",
            f"Lean Front Panel heap ({fp_unpacked:,} B).",
            "No change needed.")

    short_names = [x for x in fp if len(x.strip()) <= 3]
    if short_names:
        add("FP-04", "Front Panel", "Control Naming Clarity", "warn", "low",
            f"Very short control labels detected: {', '.join(short_names[:5])}.",
            "Use descriptive unit-tagged names (e.g., 'Voltage Limit (V)', 'Timeout (ms)').")
    else:
        add("FP-04", "Front Panel", "Control Naming Clarity", "pass", "low",
            "Front Panel labels are readable and descriptive.",
            "Include engineering units in parentheses for numeric controls/indicators.")

    # --- 3. DOCUMENTATION ---
    if not desc:
        add("DOC-01", "Documentation", "VI Description (Context Help)", "fail", "medium",
            "Missing VI Description in `STRG` — Context Help (Ctrl+H) will be blank.",
            "Fill File → VI Properties → Documentation with a 1–2 sentence summary, inputs/outputs, and hardware assumptions.")
    elif len(desc) < 35:
        add("DOC-01", "Documentation", "VI Description (Context Help)", "warn", "low",
            f"Very short VI Description ({len(desc)} chars): \"{desc}\".",
            "Expand with expected inputs, units, side effects, and error behavior.")
    else:
        add("DOC-01", "Documentation", "VI Description (Context Help)", "pass", "low",
            f"Clear VI Description present ({len(desc)} chars).",
            "Update description whenever Connector Pane or behavior changes.")

    if len(cmts) == 0 and (bd_unpacked > 10000 or len(subvis) >= 2):
        add("DOC-02", "Documentation", "Block Diagram Comments / Free Labels", "warn", "medium",
            "0 free-label comments detected on a non-trivial Block Diagram.",
            "Add concise yellow free-labels summarizing sequence stages, SCPI assumptions, timing margins, and non-obvious math.")
    else:
        add("DOC-02", "Documentation", "Block Diagram Comments / Free Labels", "pass", "low",
            f"{len(cmts)} Block Diagram free-label comment(s) found.",
            "Keep diagram comments synchronized when refactoring code.")

    if rev_count is not None and rev_count >= 50:
        add("DOC-03", "Documentation", "Revision Churn / Maintenance", "warn", "low",
            f"High internal save/revision count (#{rev_count}) — possible frequent hotfixing.",
            "Review VI for hidden regression debt, add automated unit tests (Caraya / VI Tester), and document changes in Git commits.")
    else:
        add("DOC-03", "Documentation", "Revision Churn / Maintenance", "pass", "low",
            f"Revision count healthy ({'#'+str(rev_count) if rev_count is not None else 'N/A'}).",
            "Track release history in Git tags rather than LabVIEW's internal HIST alone.")

    # --- 4. PERFORMANCE & MEMORY ---
    is_loop = any(k in arch_name.lower() for k in ("state", "qmh", "dqmh", "actor", "producer", "event", "jki"))
    if is_loop and not has_wait:
        add("PERF-01", "Performance", "CPU Busy-Loop / Missing Wait", "fail", "high",
            f"Iterative architecture '{arch_name}' has no detected Wait (ms) / Timeout / Event throttle.",
            "Add 'Wait (ms)' (e.g., 10–50 ms), 'Wait Until Next ms Multiple', or an Event/Queue timeout so the loop never pegs a CPU core at 100%.")
    else:
        add("PERF-01", "Performance", "CPU Busy-Loop / Missing Wait", "pass", "low",
            "Loop timing / wait hygiene passes static check.",
            "Verify loop iteration rates under worst-case bench load using NI Desktop Execution Trace Toolkit.")

    heavy_types = tc.get("Array", 0) + tc.get("String", 0) + tc.get("Picture", 0)
    if heavy_types >= 14:
        add("PERF-02", "Performance", "Array / String / Picture Allocation", "warn", "medium",
            f"High heap-allocated type density ({tc.get('Array',0)} Array, {tc.get('String',0)} String, {tc.get('Picture',0)} Picture).",
            "Pre-allocate arrays with Initialize Array + Replace Array Subset (avoid Build Array inside While Loops) and avoid copying large strings between loops.")
    else:
        add("PERF-02", "Performance", "Array / String / Picture Allocation", "pass", "low",
            f"Moderate memory-type footprint (Array={tc.get('Array',0)}, String={tc.get('String',0)}, Picture={tc.get('Picture',0)}).",
            "No change needed.")

    if source_only:
        add("PERF-03", "Performance", "Source-Only Separation (Git Friendly)", "pass", "low",
            "Source-Only flag (`NI.LV.All.SourceOnly`) is enabled.",
            "Great for Git — prevents noisy binary diffs caused by recompiling on different PCs.")
    else:
        add("PERF-03", "Performance", "Source-Only Separation (Git Friendly)", "warn", "medium",
            "Source-Only separation is NOT enabled (compiled object code stored inside the `.vi`).",
            "Enable File → VI Properties → General → 'Separate compiled code from source file' so Git diffs only reflect real edits.")

    # --- 5. GENERAL & PORTABILITY ---
    hard_ips = [v for v in (cats.get("visa_resources") or []) if re.search(r"192\.168\.|10\.\d+\.|172\.(?:1[6-9]|2\d|3[01])\.|COM\d+|ASRL\d+", v, re.I)]
    hard_paths = [p for p in (cats.get("file_paths") or []) if re.match(r"^[A-Za-z]:\\", p)]
    if hard_ips or hard_paths:
        items = ", ".join((hard_ips + hard_paths)[:4])
        add("GEN-01", "General & Portability", "Hardcoded IPs / Paths / COM Ports", "warn", "high",
            f"Hardcoded station-specific resource(s): {items}.",
            "Move IP addresses, VISA aliases, COM ports, and log paths into an external `.ini`/JSON config file or Front Panel control so the VI runs on any bench.")
    else:
        add("GEN-01", "General & Portability", "Hardcoded IPs / Paths / COM Ports", "pass", "low",
            "No hardcoded local drive paths or fixed IPs detected.",
            "Continue using NI-MAX aliases and relative paths (`Application Directory`).")

    has_pwr_cmd = any(re.search(r"\*rst|outp\s+on|volt\s+\d+|40001|coil", s, re.I) for s in (cats.get("scpi_commands") or []) + (cats.get("modbus_refs") or []))
    if has_pwr_cmd:
        has_safety_ref = any(re.search(r"estop|e-stop|interlock|fault|limit|abort", s, re.I) for s in subvis + (cats.get("error_messages") or []))
        if not has_safety_ref:
            add("GEN-02", "General & Portability", "Hardware Energize Safety Check", "fail", "high",
                "Energizing SCPI/Modbus commands detected (*RST/OUTP/VOLT/Modbus) without any E-Stop/interlock/abort reference!",
                "Add a hardware interlock / E-Stop check before enabling power outputs, and enforce safe output-off (`OUTP OFF`) in both normal and error shutdown paths.")
        else:
            add("GEN-02", "General & Portability", "Hardware Energize Safety Check", "pass", "low",
                "Energizing commands paired with interlock/limit/fault references.",
                "Verify physical E-Stop trips software output shutdown within required safety margin.")
    else:
        add("GEN-02", "General & Portability", "Hardware Energize Safety Check", "info", "low",
            "No power-energizing SCPI/Modbus commands detected.",
            "No change needed.")

    legacy_llb = [l for l in libs if l.lower().endswith(".llb")]
    if legacy_llb and not any("error.llb" in l.lower() for l in legacy_llb):
        add("GEN-03", "General & Portability", "Legacy `.llb` Library Usage", "warn", "low",
            f"Links to legacy `.llb` container(s): {', '.join(legacy_llb[:3])}.",
            "Migrate user `.llb` libraries to modern `.lvlib` / `.lvclass` folders for clean Git versioning and source control.")
    else:
        add("GEN-03", "General & Portability", "Legacy `.llb` Library Usage", "pass", "low",
            "No custom legacy `.llb` dependency risk detected.",
            "Prefer `.lvlib` namespaces for shared drivers.")

    conf = int(arch.get("confidence") or 0)
    if bd_unpacked > 16000 and ("Standard Dataflow" in arch_name or conf < 50):
        add("GEN-04", "General & Portability", "Architecture Structure & Scalability", "warn", "medium",
            f"Non-trivial VI ({bd_unpacked:,} B) classified as '{arch_name}' ({conf}% confidence).",
            "Consider structuring into a Typedef State Machine, QMH, or DQMH module so future features don't turn into spaghetti wiring.")
    else:
        add("GEN-04", "General & Portability", "Architecture Structure & Scalability", "pass", "low",
            f"Clear architectural pattern: {arch_name} ({conf}% confidence).",
            "Document architecture choice in project README / Main VI header.")

    # BD-09: Legacy Spaghetti / Monolithic Architecture Risk
    spag = vi.get("spaghetti") or {}
    spag_score = int(spag.get("score") or 0)
    spag_tier = spag.get("tier", "Clean")
    spag_reasons = "; ".join((spag.get("reasons") or [])[:3]) or "Compact modular diagram."
    if spag_score >= 70:
        add("BD-09", "Block Diagram", "Spaghetti / Monolithic Architecture Risk", "fail", "high",
            f"Spaghetti score {spag_score}/100 ({spag_tier}): {spag_reasons}.",
            "Break this mega-VI into cohesive SubVIs / QMH or DQMH modules (one responsibility per loop/module, target < 40 KB unpacked per VI).")
    elif spag_score >= 45:
        add("BD-09", "Block Diagram", "Spaghetti / Monolithic Architecture Risk", "warn", "medium",
            f"Spaghetti score {spag_score}/100 ({spag_tier}): {spag_reasons}.",
            "Extract parallel state loops and hardware drivers into dedicated `.lvlib` SubVIs before adding new features.")
    else:
        add("BD-09", "Block Diagram", "Spaghetti / Monolithic Architecture Risk", "pass", "low",
            f"Spaghetti score {spag_score}/100 ({spag_tier}).",
            "Keep new logic modular as the VI evolves.")

    # BD-10: Express VI Overuse
    exp_n = int(spag.get("express_vi_count") or len(inv.get("express_vis") or []))
    if exp_n >= 15:
        add("BD-10", "Block Diagram", "Express VI Overuse", "fail", "high",
            f"Found {exp_n} embedded Express VI UUID instances — severely bloats VI size and hides configuration.",
            "Right-click each Express VI → 'Open Front Panel' (convert to regular SubVI) or replace with direct DAQmx / File I/O / VISA primitives.")
    elif exp_n >= 5:
        add("BD-10", "Block Diagram", "Express VI Overuse", "warn", "medium",
            f"Found {exp_n} embedded Express VI UUID instances.",
            "Replace hot-loop Express VIs with low-level primitives for faster execution, smaller binary size, and cleaner diffs.")
    else:
        add("BD-10", "Block Diagram", "Express VI Overuse", "pass", "low",
            f"Minimal Express VI usage ({exp_n} UUID instance(s)).",
            "Prefer low-level LabVIEW APIs for production ATE code.")

    # Precision checks on raw strings + BD comments + elements
    blob_low = " ".join(
        list(vi.get("strings") or [])[:400]
        + list(bd_el)
        + list(subvis)
        + list(cmts)
    ).lower()

    # PERF-04: Handle / Refnum Leak Risk
    open_close_pairs = [
        ("VISA", r"visa open", r"visa close"),
        ("Queue", r"obtain queue", r"release queue"),
        ("File", r"open/create", r"close file"),
        ("DAQmx", r"daqmx create", r"clear task"),
        ("TCP", r"tcp open", r"tcp close"),
    ]
    leaks = [
        lbl for lbl, op_pat, cl_pat in open_close_pairs
        if re.search(op_pat, blob_low) and not re.search(cl_pat, blob_low)
    ]
    if leaks:
        add("PERF-04", "Performance", "Handle / Refnum Leak Risk", "warn", "high",
            f"Detected Open/Acquire without matching Close/Release for: {', '.join(leaks)}.",
            f"Always pair Open/Create with Close/Release outside the main loop (even on error!) for: {', '.join(leaks)}.")
    else:
        add("PERF-04", "Performance", "Handle / Refnum Leak Risk", "pass", "low",
            "No unmatched Open/Close handle pattern detected in static scan.",
            "Confirm every session refnum closes on both normal and error paths.")

    # BD-11: Local/Global Variable & Race-Condition Risk
    has_var_risk = bool(re.search(r"local variable|global variable|value \(signaling\)", blob_low))
    if has_var_risk and spag_score >= 45:
        add("BD-11", "Block Diagram", "Local/Global Variable Race-Condition Risk", "warn", "medium",
            "Local/Global Variables or Signaling Property Nodes detected inside a high-complexity VI — possible read/write race condition.",
            "Replace shared Local/Global Variables with Shift Registers, Functional Global Variables (FGV), or QMH/DQMH message queues.")
    elif has_var_risk:
        add("BD-11", "Block Diagram", "Local/Global Variable Race-Condition Risk", "warn", "low",
            "Local/Global Variable or Signaling Value reference detected.",
            "Prefer dataflow wires or Shift Registers over Local/Global Variables where possible.")
    else:
        add("BD-11", "Block Diagram", "Local/Global Variable Race-Condition Risk", "pass", "low",
            "No Local/Global Variable race-condition pattern flagged.",
            "Keep state localized inside Shift Registers or FGV modules.")

    # BD-12: Sequence Structure Smell
    if re.search(r"flat sequence|stacked sequence", blob_low):
        add("BD-12", "Block Diagram", "Sequence Structure Smell", "warn", "medium",
            "Flat/Stacked Sequence Structure detected — hurts readability and prevents error-short-circuiting.",
            "Replace Sequence Structures with a State Machine (Typedef Enum + Case Structure) or error-wire dataflow ordering.")
    else:
        add("BD-12", "Block Diagram", "Sequence Structure Smell", "pass", "low",
            "No Flat/Stacked Sequence Structure detected.",
            "Use error wire chaining to enforce execution order instead of sequence frames.")

    # Compute overall & per-category health scores
    penalties = {"fail": {"high": 14, "medium": 9, "low": 5}, "warn": {"high": 7, "medium": 4, "low": 2}}
    score = 100
    cat_scores: Dict[str, List[int]] = {}
    for ch in checks:
        st, pr = ch["status"], ch["priority"]
        pen = penalties.get(st, {}).get(pr, 0)
        score -= pen
        cat_scores.setdefault(ch["category"], [100, 0])
        cat_scores[ch["category"]][0] = max(0, cat_scores[ch["category"]][0] - pen * 2)
        cat_scores[ch["category"]][1] += 1
    score = max(0, min(100, score))

    categories_out = [
        {"category": k, "score": max(0, min(100, v[0])), "checks": v[1]}
        for k, v in cat_scores.items()
    ]

    return {
        "score": score,
        "grade": _grade(score),
        "counts": {
            "total": len(checks),
            "fail": sum(1 for c in checks if c["status"] == "fail"),
            "warn": sum(1 for c in checks if c["status"] == "warn"),
            "pass": sum(1 for c in checks if c["status"] == "pass"),
            "info": sum(1 for c in checks if c["status"] == "info"),
            "high_priority": sum(1 for c in checks if c["status"] in ("fail", "warn") and c["priority"] == "high"),
        },
        "categories": categories_out,
        "checks": checks,
    }


def build_improvement_plan(report: Dict[str, Any]) -> List[Dict[str, str]]:
    """Produce a prioritized P0/P1/P2 engineering modification & improvisation plan tailored to this exact diff."""
    plan: List[Dict[str, str]] = []
    a, b = report["vi_a"], report["vi_b"]
    dd = report.get("deep_diffs") or {}
    va_b = report.get("vi_analyzer_b") or {}
    va_a = report.get("vi_analyzer_a") or {}

    def push(prio: str, area: str, title: str, action: str, impact: str) -> None:
        plan.append({"priority": prio, "area": area, "title": title, "action": action, "impact": impact})

    # P0 — Safety & Breaking Regressions from the DIFF
    sv_rem = (dd.get("subvis") or {}).get("removed") or []
    safety_rem = [s for s in sv_rem if re.search(r"estop|e-stop|interlock|safety|limit|alarm|fault|guard|check", s, re.I)]
    if safety_rem:
        push("P0", "Safety Regression", f"Removed safety SubVI(s): {', '.join(safety_rem)}",
             f"Re-wire {', '.join(safety_rem)} back into {b['filename']} before powering any hardware or DUT, or replace with a verified hardware interlock check.",
             "Prevents unguarded energization / bench hazard.")

    for ed in (dd.get("enums") or []):
        rem_safe = [v for v in (ed.get("removed") or []) if re.search(r"interlock|fault|estop|e-stop|abort|safety|alarm|shutdown|cleanup", v, re.I)]
        if rem_safe:
            push("P0", "State Machine Safety", f"Missing safety state(s) in '{ed['name']}': {', '.join(rem_safe)}",
                 f"Restore {', '.join(rem_safe)} state(s) into the '{ed['name']}' `.ctl` TypeDef and wire emergency output-off (`OUTP OFF`) + error logging inside their Case frames.",
                 "Ensures deterministic safe shutdown on fault or abort.")

    if a.get("labview_version") != b.get("labview_version"):
        push("P0", "Deployment Risk", f"Cross-version save: LV {a.get('labview_version')} → {b.get('labview_version')}",
             "Verify target ATE station runtime matches LabVIEW " + str(b.get("labview_version")) + " — OR use File → Save for Previous Version before deploying to older rigs, then Mass Compile.",
             "Prevents broken VIs or deployment outages on test benches.")

    # P1 — High-priority VI Analyzer failures on VI-B
    for ch in (va_b.get("checks") or []):
        if ch["status"] == "fail" or (ch["status"] == "warn" and ch["priority"] == "high"):
            push("P1", ch["category"], f"[{ch['id']}] {ch['test']}",
                 ch["recommendation"],
                 ch["finding"])

    # P1 — Changed SCPI / VISA / Modbus / DLL specifics
    cats_diff = report.get("category_diffs") or {}
    scpi_chg = cats_diff.get("scpi_commands") or {}
    if scpi_chg.get("added") or scpi_chg.get("removed"):
        push("P1", "Instrument Limits", "Verify changed SCPI command setpoints",
             f"Audit added ({', '.join(scpi_chg.get('added', [])[:4]) or 'none'}) and removed ({', '.join(scpi_chg.get('removed', [])[:4]) or 'none'}) commands against the power supply / instrument datasheet and confirm DUT voltage/current rating.",
             "Catches accidental 24V→48V or limit-doubling bugs before energizing hardware.")

    visa_chg = cats_diff.get("visa_resources") or {}
    if visa_chg.get("added") or visa_chg.get("removed"):
        push("P1", "Config Externalization", "Replace shifted hardcoded VISA/IP resources",
             f"Move {', '.join((visa_chg.get('added', []) + visa_chg.get('removed', []))[:4])} out of Block Diagram constants into a single `bench_config.ini` / JSON file loaded at Initialize.",
             "Lets the exact same VI run across multiple ATE benches with zero code edits.")

    # P2 — Concrete Engineering Improvisations / Refactoring
    if va_a and va_b and va_b.get("score", 0) < va_a.get("score", 0):
        drop = va_a["score"] - va_b["score"]
        push("P2", "Code Quality Trend", f"Health Score regressed by −{drop} pts ({va_a['grade']} {va_a['score']} → {va_b['grade']} {va_b['score']})",
             "Resolve the P1 VI Analyzer checks above before merging this release so quality moves up instead of accumulating tech debt.",
             "Keeps maintenance velocity high.")

    for ch in (va_b.get("checks") or []):
        if ch["status"] == "warn" and ch["priority"] in ("medium", "low"):
            push("P2", ch["category"], f"[{ch['id']}] {ch['test']}",
                 ch["recommendation"],
                 ch["finding"])

    # Deduplicate by title & cap cleanly
    seen = set()
    final = []
    for item in plan:
        if item["title"] not in seen:
            seen.add(item["title"])
            final.append(item)
    return final[:18]


def build_single_vi_audit(vi: Dict[str, Any]) -> Dict[str, Any]:
    """Generate a full Single-VI 'Explain Legacy VI' audit, flowchart, walkthrough & De-Spaghetti plan."""
    from flowchart_builder import build_execution_flowchart_svg, build_mermaid_flowchart

    vian = analyze_vi(vi)
    spag = vi.get("spaghetti") or {"score": 0, "tier": "Clean", "express_vi_count": 0, "enum_count": 0, "total_typed_items": 0, "reasons": []}
    inv = vi.get("subvi_inventory") or {}
    cats = vi.get("categories") or {}

    refactor_plan: List[Dict[str, str]] = []

    def push(prio: str, area: str, title: str, action: str, impact: str) -> None:
        refactor_plan.append({"priority": prio, "area": area, "title": title, "action": action, "impact": impact})

    # P0 / P1 from VI Analyzer failures
    for ch in vian["checks"]:
        if ch["status"] == "fail":
            push("P0" if ch["priority"] == "high" else "P1", ch["category"], f"[{ch['id']}] {ch['test']}", ch["recommendation"], ch["finding"])

    # De-Spaghetti Blueprint: flag each large Enum as a candidate module to split out!
    large_enums = [e for e in (vi.get("enums") or []) if len(e.get("values") or []) >= 5]
    for e in large_enums[:5]:
        vals = ", ".join(e["values"][:6]) + ("…" if len(e["values"]) > 6 else "")
        push(
            "P1" if len(e["values"]) >= 10 else "P2",
            "De-Spaghetti Split",
            f"Extract '{e.get('name', 'Enum')}' state group ({len(e['values'])} states)",
            f"Split [{vals}] into its own dedicated QMH/DQMH module or Strict TypeDef State Machine SubVI with clean error in/out terminals.",
            "Shrinks main Block Diagram and isolates bugs/testing per subsystem.",
        )

    # Remaining analyzer warnings
    for ch in vian["checks"]:
        if ch["status"] == "warn":
            push("P1" if ch["priority"] == "high" else "P2", ch["category"], f"[{ch['id']}] {ch['test']}", ch["recommendation"], ch["finding"])

    # Deduplicate
    seen = set()
    plan_clean = []
    for item in refactor_plan:
        if item["title"] not in seen:
            seen.add(item["title"])
            plan_clean.append(item)

    packed_vi = {
        "filename": vi.get("filename"),
        "format": vi.get("format"),
        "size_bytes": vi.get("size_bytes", 0),
        "sha256": vi.get("sha256", ""),
        "is_valid_rsrc": vi.get("is_valid_rsrc", False),
        "rsrc_kind": vi.get("rsrc_kind", ""),
        "labview_version": vi.get("labview_version", "Unknown"),
        "password_protected": vi.get("password_protected", False),
        "description": vi.get("description", ""),
        "icon_data_url": vi.get("icon_data_url", ""),
        "architecture": vi.get("architecture", {"name": "Unknown", "confidence": 0, "evidence": []}),
        "protocols": vi.get("protocols", []),
        "bd_elements": vi.get("bd_elements", []),
        "fp_controls": vi.get("fp_controls", []),
        "subvi_inventory": inv,
        "subvi_call_counts": vi.get("subvi_call_counts", {}),
        "subvi_details": vi.get("subvi_details", []),
        "enums": vi.get("enums", []),
        "type_counts": vi.get("type_counts", {}),
        "typed_signals": vi.get("typed_signals", []),
        "bd_comments": vi.get("bd_comments", []),
        "execution": vi.get("execution", {}),
        "spaghetti": spag,
        "code_walkthrough": vi.get("code_walkthrough", []),
        "summary": vi.get("summary", ""),
        "warnings": vi.get("warnings", []),
        "subvi_count": len(inv.get("subvis", [])),
        "express_vi_count": len(inv.get("express_vis", [])),
        "dll_count": len(inv.get("dlls", [])),
    }

    from flowchart_builder import build_execution_flowchart_svg, build_mermaid_flowchart
    from instrument_flow import (
        build_instrument_flow_svg,
        build_instrument_mermaid,
        build_instrument_profile,
    )

    inst_prof = build_instrument_profile(vi)
    return {
        "ok": True,
        "vi": packed_vi,
        "vi_analyzer": vian,
        "spaghetti": spag,
        "flowchart_svg": build_execution_flowchart_svg(vi, None, side="a"),
        "mermaid": build_mermaid_flowchart(vi),
        "instrument_profile": inst_prof,
        "instrument_svg": build_instrument_flow_svg(inst_prof, f"{vi.get('filename', 'VI')} — Instrument Flow"),
        "instrument_mermaid": build_instrument_mermaid(inst_prof),
        "code_walkthrough": vi.get("code_walkthrough", []),
        "hardware_io": {
            "protocols": vi.get("protocols", []),
            "scpi_commands": cats.get("scpi_commands", []),
            "visa_resources": cats.get("visa_resources", []),
            "modbus_refs": cats.get("modbus_refs", []),
            "file_paths": cats.get("file_paths", []),
            "units_constants": cats.get("units_constants", []),
            "error_messages": cats.get("error_messages", []),
        },
        "refactor_plan": plan_clean[:20],
    }
