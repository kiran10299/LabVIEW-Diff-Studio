"""Official NI LVCompare.exe & LabVIEWCLI.exe discovery, fixed flags, paired snippet extraction & VI Server port lookup."""

from __future__ import annotations

import base64
import html as _html
import os
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

LVCOMPARE_CANDIDATES = [
    r"C:\Program Files (x86)\National Instruments\Shared\LabVIEW Compare\LVCompare.exe",
    r"C:\Program Files\National Instruments\LabVIEW Compare\LVCompare.exe",
    r"C:\Program Files\National Instruments\Shared\LabVIEW Compare\LVCompare.exe",
]
LVCLI_CANDIDATES = [
    r"C:\Program Files (x86)\National Instruments\Shared\LabVIEW CLI\LabVIEWCLI.exe",
    r"C:\Program Files\National Instruments\Shared\LabVIEW CLI\LabVIEWCLI.exe",
]
LABVIEW_CANDIDATES = [
    ("LabVIEW 2025 (64-bit)", r"C:\Program Files\National Instruments\LabVIEW 2025\LabVIEW.exe"),
    ("LabVIEW 2024 (64-bit)", r"C:\Program Files\National Instruments\LabVIEW 2024\LabVIEW.exe"),
    ("LabVIEW 2023 (64-bit)", r"C:\Program Files\National Instruments\LabVIEW 2023\LabVIEW.exe"),
    ("LabVIEW 2023 (32-bit)", r"C:\Program Files (x86)\National Instruments\LabVIEW 2023\LabVIEW.exe"),
    ("LabVIEW 2022 (64-bit)", r"C:\Program Files\National Instruments\LabVIEW 2022\LabVIEW.exe"),
    ("LabVIEW 2021 (64-bit)", r"C:\Program Files\National Instruments\LabVIEW 2021\LabVIEW.exe"),
]


def _read_vi_server_port(lv_exe: str) -> int:
    """Read server.tcp.port from adjacent LabVIEW.ini, defaulting to NI's standard 3363."""
    if not lv_exe:
        return 3363
    ini = Path(lv_exe).parent / "LabVIEW.ini"
    if ini.is_file():
        try:
            txt = ini.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"(?im)^\s*server\.tcp\.port\s*=\s*(\d+)", txt)
            if m:
                return int(m.group(1))
        except Exception:
            pass
    return 3363


def _is_port_open(port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def detect_ni_tools() -> Dict[str, Any]:
    lvcompare = next((p for p in LVCOMPARE_CANDIDATES if os.path.exists(p)), "")
    lvcli = next((p for p in LVCLI_CANDIDATES if os.path.exists(p)), "")
    versions: List[Dict[str, Any]] = []
    for lbl, p in LABVIEW_CANDIDATES:
        if os.path.exists(p):
            pt = _read_vi_server_port(p)
            versions.append({"label": lbl, "path": p, "port": pt, "port_open": _is_port_open(pt)})
    has_vian_addon = any(
        (Path(v["path"]).parent / "vi.lib" / "addons" / "analyzer").is_dir()
        for v in versions
    )
    return {
        "lvcompare_available": bool(lvcompare),
        "lvcompare_path": lvcompare,
        "labview_cli_available": bool(lvcli),
        "labview_cli_path": lvcli,
        "vi_analyzer_toolkit_available": has_vian_addon,
        "labview_versions": versions,
    }


def launch_lvcompare(path_a: str, path_b: str, lv_path: str = "", flags: List[str] | None = None) -> Dict[str, Any]:
    tools = detect_ni_tools()
    if not tools["lvcompare_available"]:
        return {"ok": False, "error": "LVCompare.exe not found on this machine."}
    pa, pb = Path(path_a), Path(path_b)
    if not pa.is_file() or not pb.is_file():
        return {"ok": False, "error": "Both VI file paths must exist on disk."}
    cmd = [tools["lvcompare_path"], str(pa), str(pb)]
    if lv_path and os.path.exists(lv_path):
        cmd += ["-lvpath", lv_path]
    for fl in (flags or []):
        if fl in ("-noattr", "-nofp", "-nofppos", "-nobd", "-nobdcosm", "-nobdpos"):
            cmd.append(fl)
    try:
        subprocess.Popen(cmd, close_fds=True)
        return {"ok": True, "launched": cmd}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _parse_ni_diff_html(report_html: Path) -> Tuple[List[Dict[str, Any]], List[str], int]:
    """Parse NI CreateComparisonReport diff.html (or rescue diff_files/*_1.png + *_2.png if LabVIEW crashed late)."""
    base_dir = report_html.parent
    img_dir = report_html.with_name(report_html.stem + "_files")
    if not img_dir.is_dir():
        img_dir = base_dir
    raw = report_html.read_text(encoding="utf-8", errors="replace") if report_html.is_file() else ""
    if not raw and not img_dir.is_dir():
        return [], [], 0

    # Extract readable object-level change lines
    text_items: List[str] = []
    seen_txt = set()
    for m in re.findall(r"<(?:li|td)[^>]*>(.*?)</(?:li|td)>", raw, re.S) if raw else []:
        t = re.sub(r"<[^>]+>", " ", m)
        t = _html.unescape(re.sub(r"\s+", " ", t)).strip()
        if not t or len(t) < 6 or len(t) > 220:
            continue
        if t.lower().startswith(("first vi:", "second vi:", "labview vi comparison", "c:\\program files", "d:\\")):
            continue
        if any(k in t.lower() for k in ("changed", "added", "removed", "deleted", "moved", "resized", "fonts", "value", "type")):
            if t not in seen_txt:
                seen_txt.add(t)
                text_items.append(t)
                if len(text_items) >= 120:
                    break

    pngs = [p for p in img_dir.rglob("*.png") if "support" not in p.parts]
    total_pngs = len(pngs)

    groups: Dict[str, Dict[str, Path]] = {}
    for p in pngs:
        m = re.match(r"^(.*)_(1|2)\.png$", p.name)
        if m:
            key, side = m.group(1), m.group(2)
            groups.setdefault(key, {})[side] = p

    from urllib.parse import quote

    def _sort_key(k: str) -> Tuple[int, str]:
        m = re.match(r"^(\d+)", k)
        return (int(m.group(1)) if m else 999, k)

    pairs: List[Dict[str, Any]] = []
    for k in sorted(groups.keys(), key=_sort_key)[:600]:
        g = groups[k]
        pa, pb = g.get("1"), g.get("2")
        item: Dict[str, Any] = {"id": k, "label": f"Diff Region #{k.split('_')[0]}"}
        if pa and pa.is_file():
            item["img_a"] = f"/api/ni-report/img?dir={quote(str(pa.parent), safe='')}&name={quote(pa.name, safe='')}"
        if pb and pb.is_file():
            item["img_b"] = f"/api/ni-report/img?dir={quote(str(pb.parent), safe='')}&name={quote(pb.name, safe='')}"
        notes: List[str] = []
        if raw:
            anchor = re.search(rf"{re.escape(k)}_1\.png", raw)
            if anchor:
                snippet_html = raw[anchor.end() : anchor.end() + 1400]
                for nm in re.findall(r"<li[^>]*>(.*?)</li>", snippet_html, re.S)[:6]:
                    nt = _html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", nm))).strip()
                    if nt:
                        notes.append(nt[:180])
        if notes:
            item["notes"] = notes
        joined = " ".join(notes).lower()
        item["text"] = (item["label"] + " " + joined).lower()
        if "added" in joined and "removed" not in joined and "changed" not in joined:
            item["kind"] = "added"
        elif "removed" in joined or "deleted" in joined:
            item["kind"] = "removed"
        elif "moved" in joined or "resized" in joined:
            item["kind"] = "moved"
        else:
            item["kind"] = "changed"
        pairs.append(item)

    return pairs, text_items, total_pngs


def _ensure_labview_running(lv_exe: str, port: int, wait_secs: int = 35) -> bool:
    """If VI Server port is closed, launch LabVIEW.exe and wait until port opens."""
    if _is_port_open(port, timeout=0.6):
        return True
    if not lv_exe or not os.path.exists(lv_exe):
        return False
    try:
        subprocess.Popen([lv_exe], close_fds=True)
    except Exception:
        return False
    deadline = time.time() + max(5, wait_secs)
    while time.time() < deadline:
        time.sleep(1.0)
        if _is_port_open(port, timeout=0.6):
            return True
    return False


def run_ni_comparison_report(
    path_a: str,
    path_b: str,
    lv_path: str = "",
    timeout: int = 240,
    functional_only: bool = True,
    auto_launch: bool = True,
) -> Dict[str, Any]:
    """Run official LabVIEWCLI CreateComparisonReport with `-d -nofppos -nobdcosm -noattr` & auto-launch."""
    tools = detect_ni_tools()
    if not tools["labview_cli_available"]:
        return {"ok": False, "error": "LabVIEWCLI.exe not found on this machine."}
    pa, pb = Path(path_a), Path(path_b)
    if not pa.is_file():
        return {"ok": False, "error": f"VI-A file not found: {path_a} (check drive letter & full path)."}
    if not pb.is_file():
        return {"ok": False, "error": f"VI-B file not found: {path_b} (check drive letter & full path)."}

    if lv_path and os.path.exists(lv_path):
        chosen_lv = lv_path
    else:
        open_lv = next((v["path"] for v in tools["labview_versions"] if v.get("port_open")), "")
        chosen_lv = open_lv or (tools["labview_versions"][0]["path"] if tools["labview_versions"] else "")
    port = _read_vi_server_port(chosen_lv)

    launched_lv = False
    if not _is_port_open(port, timeout=0.8):
        if auto_launch and chosen_lv:
            launched_lv = True
            if not _ensure_labview_running(chosen_lv, port, wait_secs=35):
                return {
                    "ok": False,
                    "error": (
                        f"Auto-launched {Path(chosen_lv).parent.name}, but VI Server port {port} did not open within 35s. "
                        "Check for a license/activation prompt or open Options dialog, then click OK and retry."
                    ),
                }
        else:
            others = [f"{v['label']} (port {v['port']})" for v in tools["labview_versions"] if v.get("port_open")]
            hint = f" Currently open: {', '.join(others)}." if others else " No LabVIEW VI Server port is currently listening."
            return {
                "ok": False,
                "error": (
                    f"VI Server port {port} is NOT accepting connections for {Path(chosen_lv).parent.name}.{hint} "
                    "Start LabVIEW, close any open Options/modal dialogs (click OK/Cancel), and ensure Tools → Options → VI Server → TCP/IP is checked."
                ),
            }

    out_dir = Path(tempfile.mkdtemp(prefix="lv_diff_report_"))
    report_html = out_dir / "diff.html"
    cmd = [tools["labview_cli_path"]]
    if chosen_lv:
        cmd += ["-LabVIEWPath", chosen_lv]
    cmd += [
        "-PortNumber", str(port),
        "-OperationName", "CreateComparisonReport",
        "-vi1", str(pa),
        "-vi2", str(pb),
        "-reportType", "HTML",
        "-reportPath", str(report_html),
        "-c", "-o", "-d",
    ]
    if functional_only:
        cmd += ["-nofppos", "-nobdcosm", "-noattr"]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        pairs, change_lines, total_pngs = _parse_ni_diff_html(report_html)
        flat_snippets: List[Dict[str, str]] = []
        for p in pairs[:15]:
            if p.get("img_a"):
                flat_snippets.append({"name": f"{p['label']} (VI-A)", "data_url": p["img_a"]})
            if p.get("img_b"):
                flat_snippets.append({"name": f"{p['label']} (VI-B)", "data_url": p["img_b"]})

        rescued = bool(pairs) and not report_html.is_file()
        ok = proc.returncode == 0 or bool(pairs) or report_html.is_file()
        err_msg = ""
        if not ok:
            err_msg = (proc.stderr or proc.stdout or f"Exit code {proc.returncode}").strip()[-800:]
        return {
            "ok": ok,
            "error": err_msg,
            "exit_code": proc.returncode,
            "rescued": rescued,
            "functional_only": functional_only,
            "launched_labview": launched_lv,
            "labview_used": chosen_lv,
            "port_used": port,
            "report_path": str(report_html),
            "report_exists": report_html.is_file(),
            "total_pngs_found": total_pngs,
            "pair_count": len(pairs),
            "pairs": pairs,
            "snippet_count": len(flat_snippets),
            "snippets": flat_snippets,
            "ni_changes": change_lines,
            "stdout": (proc.stdout or "")[-1200:],
            "stderr": (proc.stderr or "")[-1200:],
        }
    except subprocess.TimeoutExpired:
        pairs, change_lines, total_pngs = _parse_ni_diff_html(report_html)
        if pairs:
            return {
                "ok": True,
                "rescued": True,
                "functional_only": functional_only,
                "labview_used": chosen_lv,
                "port_used": port,
                "report_path": str(report_html),
                "report_exists": report_html.is_file(),
                "total_pngs_found": total_pngs,
                "pair_count": len(pairs),
                "pairs": pairs,
                "snippet_count": sum(bool(p.get("img_a")) + bool(p.get("img_b")) for p in pairs[:15]),
                "snippets": [],
                "ni_changes": change_lines,
                "stdout": f"Timed out at {timeout}s, but rescued {len(pairs)} snippet pair(s) from disk.",
                "stderr": "",
            }
        return {
            "ok": False,
            "error": f"LabVIEWCLI timed out after {timeout}s on port {port} — check if LabVIEW has an open modal dialog or license prompt.",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def run_native_vi_analyzer(config_path: str, lv_path: str = "", timeout: int = 240) -> Dict[str, Any]:
    """Run official NI VI Analyzer Toolkit via `LabVIEWCLI -OperationName RunVIAnalyzer`."""
    tools = detect_ni_tools()
    if not tools["labview_cli_available"]:
        return {"ok": False, "error": "LabVIEWCLI.exe not found on this machine."}
    cfg = Path((config_path or "").strip().strip('"'))
    if not cfg.is_file():
        return {"ok": False, "error": f"VI Analyzer config file (.viancfg) not found: {cfg}"}

    if lv_path and os.path.exists(lv_path):
        chosen_lv = lv_path
    else:
        open_lv = next((v["path"] for v in tools["labview_versions"] if v.get("port_open")), "")
        chosen_lv = open_lv or (tools["labview_versions"][0]["path"] if tools["labview_versions"] else "")
    port = _read_vi_server_port(chosen_lv)
    if not _is_port_open(port, timeout=0.8):
        if not _ensure_labview_running(chosen_lv, port, wait_secs=35):
            return {
                "ok": False,
                "error": f"Could not connect to LabVIEW VI Server on port {port}. Open LabVIEW and retry.",
            }

    out_dir = Path(tempfile.mkdtemp(prefix="lv_vian_report_"))
    report_html = out_dir / "vian_report.html"
    cmd = [
        tools["labview_cli_path"],
        "-LabVIEWPath", chosen_lv,
        "-PortNumber", str(port),
        "-OperationName", "RunVIAnalyzer",
        "-ConfigPath", str(cfg),
        "-ReportPath", str(report_html),
        "-ReportSaveType", "HTML",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        html_preview = ""
        if report_html.is_file():
            raw = report_html.read_text(encoding="utf-8", errors="replace")
            html_preview = raw[:4000]
        ok = proc.returncode == 0 or report_html.is_file()
        return {
            "ok": ok,
            "error": "" if ok else (proc.stderr or proc.stdout or f"Exit code {proc.returncode}").strip()[-800:],
            "report_path": str(report_html),
            "report_exists": report_html.is_file(),
            "html_preview": html_preview,
            "port_used": port,
            "stdout": (proc.stdout or "")[-1200:],
            "stderr": (proc.stderr or "")[-1200:],
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"RunVIAnalyzer timed out after {timeout}s on port {port}."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
