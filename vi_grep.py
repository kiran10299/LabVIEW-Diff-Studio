"""Pure-Python 'LabVIEW Grep' — instant full-text search across binary .vi/.ctl/.lvproj folders."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from vi_parser import extract_searchable_sections

GREP_EXTS = {".vi", ".ctl", ".vit", ".ctt", ".lvproj", ".lvlib", ".lvclass"}
SECTION_LABELS = {
    "BDHb": "Block Diagram",
    "FPHb": "Front Panel",
    "STRG": "VI Description",
    "VCTP": "Types / Enums / Labels",
    "LIvi": "SubVI Linkage",
    "LIbd": "SubVI Linkage",
    "XML": "Project XML",
    "NAME": "File name",
}
_WS_RE = re.compile(r"\s+")


def grep_project(
    folder: str | Path,
    query: str,
    regex: bool = False,
    case_sensitive: bool = False,
    sections: Optional[List[str]] = None,
    max_results: int = 600,
    max_files: int = 400,
) -> Dict[str, Any]:
    t0 = time.time()
    root = Path(str(folder).strip().strip('"'))
    if not root.is_dir():
        return {"ok": False, "error": f"Folder not found: {root}"}
    q = (query or "").strip()
    if not q:
        return {"ok": False, "error": "Search query cannot be empty."}
    if len(q) > 200:
        return {"ok": False, "error": "Search query too long (max 200 chars)."}

    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        pat = re.compile(q if regex else re.escape(q), flags)
    except re.error as exc:
        return {"ok": False, "error": f"Invalid regex pattern: {exc}"}

    allowed_secs = {s.strip() for s in sections if s and s.strip()} if sections else None

    files = sorted(
        [f for f in root.rglob("*") if f.is_file() and f.suffix.lower() in GREP_EXTS],
        key=lambda p: (len(p.parts), p.name.lower()),
    )[:max_files]

    results: List[Dict[str, Any]] = []
    total_hits = 0
    truncated = False

    for f in files:
        if total_hits >= max_results:
            truncated = True
            break
        rel_path = str(f.relative_to(root)).replace("\\", "/")
        file_hits: List[Dict[str, Any]] = []
        sec_counts: Dict[str, int] = {}

        def _add_hit(sec_key: str, text: str, m: re.Match) -> None:
            nonlocal total_hits
            start = max(0, m.start() - 70)
            end = min(len(text), m.end() + 70)
            ctx = _WS_RE.sub(" ", text[start:end]).strip()
            lbl = SECTION_LABELS.get(sec_key, sec_key)
            file_hits.append({
                "file": f.name,
                "rel_path": rel_path,
                "path": str(f),
                "section": sec_key,
                "section_label": lbl,
                "match": m.group(0),
                "context": ctx,
            })
            sec_counts[lbl] = sec_counts.get(lbl, 0) + 1
            total_hits += 1

        if allowed_secs is None or "NAME" in allowed_secs:
            for m in pat.finditer(rel_path):
                _add_hit("NAME", rel_path, m)
                if len(file_hits) >= 5 or total_hits >= max_results:
                    break

        try:
            sec_map = extract_searchable_sections(f)
        except Exception:
            sec_map = {}

        for sec_key, txt in sec_map.items():
            if allowed_secs is not None and sec_key not in allowed_secs:
                continue
            if not txt:
                continue
            sec_hits = 0
            for m in pat.finditer(txt):
                _add_hit(sec_key, txt, m)
                sec_hits += 1
                if sec_hits >= 25 or total_hits >= max_results:
                    break
            if total_hits >= max_results:
                truncated = True
                break

        if file_hits:
            results.append({
                "file": f.name,
                "rel_path": rel_path,
                "path": str(f),
                "hit_count": len(file_hits),
                "sections": sec_counts,
                "hits": file_hits,
            })

    results.sort(key=lambda r: (-r["hit_count"], r["rel_path"].lower()))
    elapsed_ms = int((time.time() - t0) * 1000)
    return {
        "ok": True,
        "folder": str(root),
        "query": q,
        "regex": regex,
        "case_sensitive": case_sensitive,
        "elapsed_ms": elapsed_ms,
        "files_scanned": len(files),
        "files_matched": len(results),
        "total_hits": total_hits,
        "truncated": truncated,
        "note": "Numeric constants stored purely as binary (e.g. an I32 502) only appear when present in labels, captions, or strings such as 'port (502)'.",
        "results": results,
    }
