"""Read-only Git Commit & Branch Diff Bridge for LabVIEW Diff Studio v6.

Uses ONLY read-only git commands (`rev-parse`, `branch`, `log`, `diff --name-status`, `show`).
Never modifies the repository working tree, index, branches, or commits.
"""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List

LABVIEW_EXTS = {".vi", ".ctl", ".vit", ".ctt", ".lvproj", ".lvlib", ".lvclass"}


def _git(repo_path: str, args: List[str], binary: bool = False, timeout: int = 20) -> subprocess.CompletedProcess:
    cmd = ["git", "-C", repo_path] + args
    if binary:
        return subprocess.run(cmd, capture_output=True, timeout=timeout)
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


def _safe_ref(ref: str) -> str:
    r = (ref or "").strip()
    if not r or r.startswith("-") or any(ch in r for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"Invalid git ref: {ref!r}")
    return r


def inspect_git_repo(repo_path: str) -> Dict[str, Any]:
    """Return repo root, branches, and latest 25 commits (strictly read-only)."""
    rp = (repo_path or "").strip().strip('"')
    if not rp or not Path(rp).is_dir():
        return {"ok": False, "error": f"Directory not found: {rp}"}
    try:
        top = _git(rp, ["rev-parse", "--show-toplevel"])
        if top.returncode != 0:
            return {"ok": False, "error": (top.stderr or "Not a git repository.").strip()}
        root = top.stdout.strip()

        br = _git(root, ["branch", "--format=%(refname:short)"])
        branches = [ln.strip() for ln in br.stdout.splitlines() if ln.strip()]

        lg = _git(root, ["log", "-n", "25", "--pretty=format:%H|%h|%ad|%an|%s", "--date=short"])
        commits: List[Dict[str, str]] = []
        if lg.returncode == 0:
            for ln in lg.stdout.splitlines():
                parts = ln.split("|", 4)
                if len(parts) == 5:
                    commits.append({
                        "hash": parts[0],
                        "short": parts[1],
                        "date": parts[2],
                        "author": parts[3],
                        "subject": parts[4],
                    })
        return {"ok": True, "root": root, "branches": branches, "commits": commits}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def list_git_changed_vis(repo_path: str, ref_a: str, ref_b: str) -> Dict[str, Any]:
    """List changed LabVIEW files between ref_a and ref_b (strictly read-only)."""
    rp = (repo_path or "").strip().strip('"')
    try:
        ra, rb = _safe_ref(ref_a), _safe_ref(ref_b)
        top = _git(rp, ["rev-parse", "--show-toplevel"])
        if top.returncode != 0:
            return {"ok": False, "error": (top.stderr or "Not a git repository.").strip()}
        root = top.stdout.strip()

        df = _git(root, ["diff", "--name-status", ra, rb])
        if df.returncode != 0:
            return {"ok": False, "error": (df.stderr or "git diff failed.").strip()}

        files: List[Dict[str, str]] = []
        for ln in df.stdout.splitlines():
            cols = ln.split("\t")
            if len(cols) < 2:
                continue
            status = cols[0].strip()
            path_str = cols[-1].strip()  # handles renames (R100\told\tnew)
            if Path(path_str).suffix.lower() in LABVIEW_EXTS:
                files.append({"status": status, "path": path_str})
        return {"ok": True, "root": root, "ref_a": ra, "ref_b": rb, "files": files}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def checkout_git_vi_pair(repo_path: str, ref_a: str, ref_b: str, rel_path: str) -> Dict[str, Any]:
    """Extract both revisions of rel_path via `git show` into a temp folder (never touches working tree)."""
    rp = (repo_path or "").strip().strip('"')
    rel = (rel_path or "").strip().replace("\\", "/").lstrip("/")
    if not rel or ".." in rel.split("/"):
        return {"ok": False, "error": f"Invalid relative path: {rel_path!r}"}
    try:
        ra, rb = _safe_ref(ref_a), _safe_ref(ref_b)
        top = _git(rp, ["rev-parse", "--show-toplevel"])
        if top.returncode != 0:
            return {"ok": False, "error": (top.stderr or "Not a git repository.").strip()}
        root = top.stdout.strip()

        ba = _git(root, ["show", f"{ra}:{rel}"], binary=True, timeout=60)
        bb = _git(root, ["show", f"{rb}:{rel}"], binary=True, timeout=60)
        if ba.returncode != 0:
            return {"ok": False, "error": f"Could not read {ra}:{rel} — {ba.stderr.decode('utf-8', 'replace').strip()}"}
        if bb.returncode != 0:
            return {"ok": False, "error": f"Could not read {rb}:{rel} — {bb.stderr.decode('utf-8', 'replace').strip()}"}

        tmp_dir = Path(tempfile.mkdtemp(prefix="lv_git_diff_"))
        base_name = Path(rel).name
        name_a = f"A_{base_name}"
        name_b = f"B_{base_name}"
        pa, pb = tmp_dir / name_a, tmp_dir / name_b
        pa.write_bytes(ba.stdout)
        pb.write_bytes(bb.stdout)
        return {
            "ok": True,
            "path_a": str(pa),
            "path_b": str(pb),
            "name_a": f"{ra[:8]}_{base_name}",
            "name_b": f"{rb[:8]}_{base_name}",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
