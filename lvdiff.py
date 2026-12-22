"""CLI Quality Gate & Automation Tool for LabVIEW Diff Studio v7 (`lvdiff.py`).

Usage:
  python lvdiff.py diff A.vi B.vi [--json F] [--md F] [--html F] [--fail-on-p0] [--min-score N] [--max-spaghetti N]
  python lvdiff.py explain MyVI.vi [--md F] [--html F]
  python lvdiff.py grep "D:\\Repo" "port 502" [--regex] [--case]
  python lvdiff.py doc "D:\\Repo" [--out DIR]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from diff_engine import compare_parsed, export_html, export_markdown
from doc_generator import DOCS_ROOT, generate_docs
from vi_analyzer import build_single_vi_audit
from vi_grep import grep_project
from vi_parser import parse_labview_file


def _cmd_diff(args: argparse.Namespace) -> int:
    pa, pb = Path(args.vi_a), Path(args.vi_b)
    if not pa.is_file() or not pb.is_file():
        print(f"ERROR: Missing file(s): {pa} / {pb}", file=sys.stderr)
        return 1
    rep = compare_parsed(parse_labview_file(pa), parse_labview_file(pb))
    c = rep["counts"]
    va_b = rep.get("vi_analyzer_b") or {}
    sp_b = (rep.get("vi_b") or {}).get("spaghetti") or {}
    p0s = [p["title"] for p in (rep.get("improvement_plan") or []) if p.get("priority") == "P0"]

    print(f"=== LabVIEW Diff Studio CLI: {pa.name} -> {pb.name} ===")
    print(f"Risk: {rep['risk'].upper()} | {rep['verdict']}")
    print(f"VI Analyzer: {c.get('grade_a')} ({c.get('health_a')}) -> {c.get('grade_b')} ({c.get('health_b')})")
    print(f"Spaghetti:   {((rep['vi_a']).get('spaghetti') or {}).get('score',0)} -> {sp_b.get('score',0)} ({sp_b.get('tier','')})")
    print(f"SubVIs:      {c.get('subvis_a')} -> {c.get('subvis_b')} | Sections changed: {c.get('sections_changed')}/{c.get('sections_total')}")
    if p0s:
        print("P0 Issues:")
        for t in p0s:
            print(f"  - [P0] {t}")

    if args.json:
        Path(args.json).write_text(json.dumps(rep, indent=2), encoding="utf-8")
    if args.md:
        Path(args.md).write_text(export_markdown(rep), encoding="utf-8")
    if args.html:
        Path(args.html).write_text(export_html(rep), encoding="utf-8")

    failed = []
    if args.fail_on_p0 and p0s:
        failed.append(f"{len(p0s)} P0 issue(s) present")
    if args.min_score is not None and int(va_b.get("score") or 0) < args.min_score:
        failed.append(f"VI-B health {va_b.get('score',0)} < min-score {args.min_score}")
    if args.max_spaghetti is not None and int(sp_b.get("score") or 0) > args.max_spaghetti:
        failed.append(f"VI-B spaghetti {sp_b.get('score',0)} > max-spaghetti {args.max_spaghetti}")

    if failed:
        print("GATE FAILED:", "; ".join(failed))
        return 2
    print("GATE PASSED")
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    p = Path(args.vi)
    if not p.is_file():
        print(f"ERROR: File not found: {p}", file=sys.stderr)
        return 1
    if args.md or args.html:
        res = generate_docs(files=[str(p)], out_root=DOCS_ROOT)
        if not res.get("ok"):
            print(f"ERROR: {res.get('error')}", file=sys.stderr)
            return 1
        if args.md:
            Path(args.md).write_text(Path(res["md_path"]).read_text(encoding="utf-8"), encoding="utf-8")
            print(f"Wrote MD: {args.md}")
        if args.html:
            Path(args.html).write_text(Path(res["html_path"]).read_text(encoding="utf-8"), encoding="utf-8")
            print(f"Wrote HTML: {args.html}")
        return 0
    audit = build_single_vi_audit(parse_labview_file(p))
    v = audit["vi"]
    print(f"=== {v['filename']} (LV {v['labview_version']}) ===")
    print(f"Health: {audit['vi_analyzer']['grade']} ({audit['vi_analyzer']['score']}/100) | Spaghetti: {audit['spaghetti']['score']}/100 ({audit['spaghetti']['tier']})")
    print(f"SubVIs: {v['subvi_count']} | Express VIs: {v['express_vi_count']}")
    protos = (audit.get("instrument_profile") or {}).get("protocols") or []
    print("Protocols:", ", ".join(pr["name"] for pr in protos) or "None detected")
    for st in audit["code_walkthrough"]:
        print(f"  - {st['stage']}: {st['detail'][:160]}")
    return 0


def _cmd_grep(args: argparse.Namespace) -> int:
    res = grep_project(args.folder, args.query, regex=args.regex, case_sensitive=args.case)
    if not res.get("ok"):
        print(f"ERROR: {res.get('error')}", file=sys.stderr)
        return 1
    print(f"Scanned {res['files_scanned']} files in {res['elapsed_ms']} ms — {res['total_hits']} hit(s) in {res['files_matched']} file(s)")
    for f in res["results"]:
        for h in f["hits"][:10]:
            print(f"{h['rel_path']} [{h['section_label']}] {h['context']}")
    return 0


def _cmd_doc(args: argparse.Namespace) -> int:
    out_dir = Path(args.out) if args.out else DOCS_ROOT
    res = generate_docs(folder=args.folder, out_root=out_dir)
    if not res.get("ok"):
        print(f"ERROR: {res.get('error')}", file=sys.stderr)
        return 1
    print(f"Documented {res['vi_count']} VI(s) in {res['elapsed_s']}s (failed: {len(res['failed'])})")
    print(f"MD:   {res['md_path']}")
    print(f"HTML: {res['html_path']}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="LabVIEW Diff Studio v7 CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("diff", help="Diff two VIs with optional CI quality gates")
    d.add_argument("vi_a")
    d.add_argument("vi_b")
    d.add_argument("--json")
    d.add_argument("--md")
    d.add_argument("--html")
    d.add_argument("--fail-on-p0", action="store_true")
    d.add_argument("--min-score", type=int)
    d.add_argument("--max-spaghetti", type=int)
    d.set_defaults(fn=_cmd_diff)

    ex = sub.add_parser("explain", help="Explain and audit a single legacy VI")
    ex.add_argument("vi")
    ex.add_argument("--md")
    ex.add_argument("--html")
    ex.set_defaults(fn=_cmd_explain)

    gr = sub.add_parser("grep", help="Full-text search across binary .vi/.ctl folders")
    gr.add_argument("folder")
    gr.add_argument("query")
    gr.add_argument("--regex", action="store_true")
    gr.add_argument("--case", action="store_true")
    gr.set_defaults(fn=_cmd_grep)

    dc = sub.add_parser("doc", help="Generate detailed .md and .html docs for a folder")
    dc.add_argument("folder")
    dc.add_argument("--out")
    dc.set_defaults(fn=_cmd_doc)

    args = ap.parse_args()
    return int(args.fn(args))


if __name__ == "__main__":
    sys.exit(main())
