"""FastAPI server for LabVIEW Diff Studio v7 (local-first on http://127.0.0.1:8790)."""

from __future__ import annotations

import base64
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel

from ai_debugger import explain_diff_ai
from diff_engine import compare_folders, compare_parsed, export_html, export_markdown
from doc_generator import DOCS_ROOT, generate_docs
from git_bridge import checkout_git_vi_pair, inspect_git_repo, list_git_changed_vis
from history_store import get_report as hist_get_report, list_history, save_report, trend as hist_trend
from ni_bridge import detect_ni_tools, launch_lvcompare, run_native_vi_analyzer, run_ni_comparison_report
from project_impact import analyze_project_impact, compute_change_blast_radius
from sample_data import get_sample_report
from vi_analyzer import build_single_vi_audit
from vi_grep import grep_project
from vi_parser import parse_labview_bytes, parse_labview_file

UI_HTML = Path(__file__).parent / "ui" / "index.html"
MAX_UPLOAD_BYTES = 40 * 1024 * 1024  # 40 MB per file

app = FastAPI(title="LabVIEW Diff Studio", version="7.0.0")


class PathsReq(BaseModel):
    path_a: str
    path_b: str
    project_folder: str = ""


class FoldersReq(BaseModel):
    dir_a: str
    dir_b: str


class LVCompareReq(BaseModel):
    path_a: str
    path_b: str
    lv_path: str = ""
    flags: List[str] = []
    functional_only: bool = True
    auto_launch: bool = True


class NiVianReq(BaseModel):
    config_path: str
    lv_path: str = ""


class GitRepoReq(BaseModel):
    repo_path: str


class GitDiffListReq(BaseModel):
    repo_path: str
    ref_a: str
    ref_b: str


class GitDiffViReq(BaseModel):
    repo_path: str
    ref_a: str
    ref_b: str
    rel_path: str


class ExplainReq(BaseModel):
    report: Dict[str, Any]
    use_cloud: bool = True


class ExportReq(BaseModel):
    report: Dict[str, Any]


class SingleUploadReq(BaseModel):
    name: str
    data: str  # base64


class SinglePathReq(BaseModel):
    path: str


class ProjectImpactReq(BaseModel):
    folder: str


class GrepReq(BaseModel):
    folder: str
    query: str
    regex: bool = False
    case_sensitive: bool = False
    sections: List[str] = []


class DocsFolderReq(BaseModel):
    folder: str
    title: str = ""


class DocsSingleReq(BaseModel):
    path: str


class UploadJsonReq(BaseModel):
    name_a: str
    data_a: str  # base64
    name_b: str
    data_b: str  # base64


def _safe_save_history(kind: str, report: Dict[str, Any]) -> None:
    try:
        report["history_id"] = save_report(kind, report)
    except Exception:
        pass


def _is_inside(child: Path, root: Path) -> bool:
    try:
        return str(child.resolve()).lower().startswith(str(root.resolve()).lower())
    except Exception:
        return False


@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    if not UI_HTML.exists():
        return HTMLResponse("<h1>UI missing</h1>", status_code=404)
    return HTMLResponse(UI_HTML.read_text(encoding="utf-8"))


@app.get("/api/health")
async def health():
    tools = detect_ni_tools()
    return {"ok": True, "service": "LabVIEW Diff Studio", "version": "7.0.0", "ni_tools": tools}


@app.get("/api/tools")
async def tools():
    return detect_ni_tools()


@app.get("/api/sample")
async def sample():
    return get_sample_report()


@app.post("/api/diff/upload")
async def diff_upload(req: UploadJsonReq):
    try:
        ba = base64.b64decode(req.data_a.split(",")[-1])
        bb = base64.b64decode(req.data_b.split(",")[-1])
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid base64 upload: {exc}")
    if len(ba) > MAX_UPLOAD_BYTES or len(bb) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 40 MB limit.")
    pa = parse_labview_bytes(ba, req.name_a or "VI_A.vi")
    pb = parse_labview_bytes(bb, req.name_b or "VI_B.vi")
    rep = compare_parsed(pa, pb)
    tmp_dir = Path(tempfile.mkdtemp(prefix="lv_diff_upload_"))
    safe_a = Path(req.name_a or "VI_A.vi").name
    safe_b = Path(req.name_b or "VI_B.vi").name
    if safe_a == safe_b:
        safe_b = "B_" + safe_b
    fp_a, fp_b = tmp_dir / safe_a, tmp_dir / safe_b
    fp_a.write_bytes(ba)
    fp_b.write_bytes(bb)
    rep["path_a"] = str(fp_a)
    rep["path_b"] = str(fp_b)
    _safe_save_history("diff-upload", rep)
    return rep


@app.post("/api/diff/paths")
async def diff_paths(req: PathsReq):
    p_a, p_b = Path(req.path_a.strip().strip('"')), Path(req.path_b.strip().strip('"'))
    if not p_a.is_file() or not p_b.is_file():
        raise HTTPException(status_code=404, detail="One or both file paths do not exist on disk.")
    pa = parse_labview_file(p_a)
    pb = parse_labview_file(p_b)
    rep = compare_parsed(pa, pb)
    rep["path_a"] = str(p_a)
    rep["path_b"] = str(p_b)
    try:
        proj_dir = Path(req.project_folder.strip().strip('"')) if req.project_folder.strip() else p_b.parent
        rep["blast_radius"] = compute_change_blast_radius(rep, proj_dir, p_b.name)
    except Exception:
        rep["blast_radius"] = None
    _safe_save_history("diff-paths", rep)
    return rep


@app.post("/api/diff/folders")
async def diff_folders(req: FoldersReq):
    res = compare_folders(req.dir_a.strip().strip('"'), req.dir_b.strip().strip('"'))
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Invalid folder paths"))
    return res


@app.post("/api/single/upload")
async def single_upload(req: SingleUploadReq):
    try:
        raw = base64.b64decode(req.data.split(",")[-1])
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid base64 upload: {exc}")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 40 MB limit.")
    vi = parse_labview_bytes(raw, req.name or "Legacy_VI.vi")
    audit = build_single_vi_audit(vi)
    tmp_dir = Path(tempfile.mkdtemp(prefix="lv_single_upload_"))
    fp = tmp_dir / Path(req.name or "Legacy_VI.vi").name
    fp.write_bytes(raw)
    audit["path"] = str(fp)
    _safe_save_history("single", audit)
    return audit


@app.post("/api/single/path")
async def single_path(req: SinglePathReq):
    p = Path(req.path.strip().strip('"'))
    if not p.is_file():
        raise HTTPException(status_code=404, detail=f"File not found on disk: {p}")
    vi = parse_labview_file(p)
    audit = build_single_vi_audit(vi)
    audit["path"] = str(p)
    _safe_save_history("single", audit)
    return audit


@app.post("/api/project/impact")
async def project_impact(req: ProjectImpactReq):
    res = analyze_project_impact(req.folder.strip().strip('"'))
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Invalid folder path"))
    return res


@app.post("/api/grep")
async def api_grep(req: GrepReq):
    res = grep_project(
        req.folder,
        req.query,
        regex=req.regex,
        case_sensitive=req.case_sensitive,
        sections=req.sections or None,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Grep failed"))
    return res


@app.post("/api/docs/generate")
async def api_docs_generate(req: DocsFolderReq):
    res = generate_docs(folder=req.folder, out_root=DOCS_ROOT, title=req.title)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Documentation generation failed"))
    return res


@app.post("/api/docs/single")
async def api_docs_single(req: DocsSingleReq):
    p = Path(req.path.strip().strip('"'))
    if not p.is_file():
        raise HTTPException(status_code=404, detail=f"File not found: {p}")
    res = generate_docs(files=[str(p)], out_root=DOCS_ROOT)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Single-VI docs failed"))
    return res


@app.get("/api/docs/download")
async def api_docs_download(path: str):
    p = Path(path)
    if not p.is_file() or p.suffix.lower() not in (".md", ".html") or not _is_inside(p, DOCS_ROOT):
        raise HTTPException(status_code=404, detail="Documentation file not found.")
    media = "text/markdown; charset=utf-8" if p.suffix.lower() == ".md" else "text/html; charset=utf-8"
    return Response(
        content=p.read_bytes(),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{p.name}"'},
    )


@app.get("/api/docs/view")
async def api_docs_view(path: str):
    p = Path(path)
    if not p.is_file() or p.suffix.lower() != ".html" or not _is_inside(p, DOCS_ROOT):
        raise HTTPException(status_code=404, detail="Documentation HTML not found.")
    return HTMLResponse(p.read_text(encoding="utf-8", errors="replace"))


@app.post("/api/lvcompare")
async def run_lvcompare(req: LVCompareReq):
    res = launch_lvcompare(req.path_a.strip().strip('"'), req.path_b.strip().strip('"'), req.lv_path, req.flags)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "LVCompare failed"))
    return res


@app.post("/api/ni-report")
async def run_ni_report(req: LVCompareReq):
    res = run_ni_comparison_report(
        req.path_a.strip().strip('"'),
        req.path_b.strip().strip('"'),
        req.lv_path,
        functional_only=req.functional_only,
        auto_launch=req.auto_launch,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "NI report generation failed"))
    return res


@app.get("/api/ni-report/img")
async def ni_report_img(dir: str, name: str):
    if not re.match(r"^[\w\-]+\.png$", name or ""):
        raise HTTPException(status_code=400, detail="Invalid image filename.")
    tmp_root = Path(tempfile.gettempdir()).resolve()
    d = Path(dir)
    if not d.is_dir() or "lv_diff_report_" not in str(d) or not _is_inside(d, tmp_root):
        raise HTTPException(status_code=404, detail="Snippet directory not allowed or missing.")
    p = (d / name).resolve()
    if not p.is_file() or not _is_inside(p, tmp_root):
        raise HTTPException(status_code=404, detail="Snippet PNG not found.")
    return Response(content=p.read_bytes(), media_type="image/png")


@app.post("/api/ni-vianalyzer")
async def run_ni_vian(req: NiVianReq):
    res = run_native_vi_analyzer(req.config_path, req.lv_path)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Native VI Analyzer failed"))
    return res


@app.get("/api/ni-report/open")
async def open_ni_report(path: str):
    tmp_root = Path(tempfile.gettempdir()).resolve()
    p = Path(path)
    if (
        not p.is_file()
        or p.suffix.lower() != ".html"
        or ("lv_diff_report_" not in str(p) and "lv_vian_report_" not in str(p))
        or not _is_inside(p, tmp_root)
    ):
        raise HTTPException(status_code=404, detail="Report file not found.")
    return HTMLResponse(p.read_text(encoding="utf-8", errors="replace"))


@app.post("/api/git/repo")
async def git_repo(req: GitRepoReq):
    res = inspect_git_repo(req.repo_path)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Invalid git repo"))
    return res


@app.post("/api/git/diff-list")
async def git_diff_list(req: GitDiffListReq):
    res = list_git_changed_vis(req.repo_path, req.ref_a, req.ref_b)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Git diff failed"))
    return res


@app.post("/api/git/diff-vi")
async def git_diff_vi(req: GitDiffViReq):
    co = checkout_git_vi_pair(req.repo_path, req.ref_a, req.ref_b, req.rel_path)
    if not co.get("ok"):
        raise HTTPException(status_code=400, detail=co.get("error", "Git checkout pair failed"))
    pa = parse_labview_file(co["path_a"])
    pb = parse_labview_file(co["path_b"])
    pa["filename"] = co["name_a"]
    pb["filename"] = co["name_b"]
    rep = compare_parsed(pa, pb)
    rep["path_a"] = co["path_a"]
    rep["path_b"] = co["path_b"]
    try:
        top_res = inspect_git_repo(req.repo_path)
        if top_res.get("ok"):
            proj_dir = Path(top_res["root"]) / Path(req.rel_path).parent
            rep["blast_radius"] = compute_change_blast_radius(rep, proj_dir, Path(req.rel_path).name)
    except Exception:
        rep["blast_radius"] = None
    _safe_save_history("git-diff", rep)
    return rep


@app.get("/api/history/trend")
async def api_history_trend(name: str):
    return {"ok": True, "name": name, "points": hist_trend(name)}


@app.get("/api/history")
async def api_history_list(limit: int = 100, q: str = ""):
    return {"ok": True, "items": list_history(limit=limit, q=q)}


@app.get("/api/history/{row_id}")
async def api_history_get(row_id: int):
    row = hist_get_report(row_id)
    if not row:
        raise HTTPException(status_code=404, detail="History record not found.")
    return {"ok": True, **row}


@app.post("/api/explain")
async def explain(req: ExplainReq):
    return explain_diff_ai(req.report) if req.use_cloud else explain_diff_ai(req.report, worker_url="")


@app.post("/api/export/markdown", response_class=PlainTextResponse)
async def exp_md(req: ExportReq):
    return PlainTextResponse(export_markdown(req.report), media_type="text/markdown")


@app.post("/api/export/html", response_class=HTMLResponse)
async def exp_html(req: ExportReq):
    return HTMLResponse(export_html(req.report))


if __name__ == "__main__":
    import sys
    import uvicorn

    if sys.stdout is None or sys.stderr is None:
        log_fp = open(Path(__file__).parent / "app.log", "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_fp
        if sys.stderr is None:
            sys.stderr = log_fp
    uvicorn.run(app, host="127.0.0.1", port=8790, log_config=None, use_colors=False)
