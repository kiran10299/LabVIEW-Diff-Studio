"""Unit & integration tests verifying real NI LabVIEW 2025 RSRC parsing, diffs, XML, and FastAPI."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diff_engine import compare_folders, compare_parsed, export_html, export_markdown
from ni_bridge import detect_ni_tools
from sample_data import get_sample_report
from server import app
from vi_parser import parse_labview_bytes, parse_labview_file


class TestLabVIEWDiffStudio(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_sample_report_and_exports(self) -> None:
        rep = get_sample_report()
        self.assertEqual(rep["risk"], "high")
        self.assertGreaterEqual(rep["counts"]["critical"], 3)
        self.assertEqual(rep["counts"]["subvis_a"], 4)
        self.assertEqual(rep["counts"]["subvis_b"], 5)
        self.assertIn("State Machine", rep["vi_a"]["architecture"]["name"])
        self.assertIn("QMH", rep["vi_b"]["architecture"]["name"])
        self.assertTrue(len(rep["vi_a"]["protocols"]) >= 1)
        self.assertIn("deep_diffs", rep)
        self.assertIn("subvis", rep["deep_diffs"])
        self.assertIn("protocols", rep["deep_diffs"])
        self.assertIn("enums", rep["deep_diffs"])
        self.assertIn("type_counts", rep["deep_diffs"])
        self.assertEqual(rep["counts"]["enums_changed"], 1)
        self.assertEqual(len(rep["stage_comparison"]), 5)
        self.assertIn("<svg", rep["flowcharts"]["svg_a"])
        self.assertIn("<svg", rep["flowcharts"]["svg_b"])
        self.assertIn("<svg", rep["flowcharts"]["call_graph_svg"])
        self.assertIn("flowchart TD", rep["flowcharts"]["mermaid_a"])
        self.assertIn("vi_analyzer_a", rep)
        self.assertIn("vi_analyzer_b", rep)
        self.assertGreaterEqual(rep["vi_analyzer_a"]["counts"]["total"], 18)
        self.assertTrue(rep["vi_analyzer_a"]["score"] > rep["vi_analyzer_b"]["score"])
        self.assertTrue(any(p["priority"] == "P0" for p in rep["improvement_plan"]))
        self.assertIn("PLC_EStop_Check.vi", rep["category_diffs"]["dependencies"]["removed"])
        md = export_markdown(rep)
        self.assertIn("ATE_PowerSupply_v1.vi", md)
        self.assertIn("Connected SubVIs", md)
        self.assertIn("```mermaid", md)
        self.assertIn("VI Analyzer Health Score", md)
        self.assertIn("Prioritized Modification", md)
        ht = export_html(rep)
        self.assertIn("BDHb", ht)
        self.assertIn("Execution Flowcharts", ht)
        self.assertIn("Modification &amp; Improvisation Plan", ht)
        self.assertIn("<svg", ht)

    def test_real_ni_labview_2025_example_vi(self) -> None:
        ex_dir = pathlib.Path(r"C:\Program Files\National Instruments\LabVIEW 2025\examples")
        if not ex_dir.is_dir():
            self.skipTest("NI LabVIEW 2025 examples not installed")
        sm = ex_dir / r"Design Patterns\State Machine\State Machine Fundamentals.vi"
        gpib = ex_dir / r"Instrument IO\GPIB\GPIB with VISA functions.vi"
        if sm.is_file() and gpib.is_file():
            vis = [sm, gpib]
        else:
            vis = list(ex_dir.rglob("*.vi"))[:2]
        self.assertEqual(len(vis), 2)
        pa = parse_labview_file(vis[0])
        pb = parse_labview_file(vis[1])
        self.assertTrue(pa["is_valid_rsrc"])
        self.assertTrue(pb["is_valid_rsrc"])
        self.assertIn("BDHb", pa["sections"])
        self.assertIn("LVSR", pa["sections"])
        self.assertFalse(pa["password_protected"])
        self.assertFalse(pb["password_protected"])
        self.assertTrue(pa["icon_data_url"].startswith("data:image/png;base64,"))
        self.assertTrue(pb["icon_data_url"].startswith("data:image/png;base64,"))
        self.assertTrue(pa["description"])
        if sm.is_file() and gpib.is_file():
            self.assertTrue(pa["description"].startswith("Demonstrates"))
            self.assertEqual(pa["architecture"]["name"], "State Machine")
            self.assertTrue(any("Initialize" in e["values"] and "Stop" in e["values"] for e in pa["enums"]))
            self.assertEqual(pa["execution"]["revision_count"], 11)
            self.assertTrue(pa["execution"]["bd_unpacked_bytes"] > 10000)
            self.assertTrue(pb["description"].startswith("This example"))
            self.assertTrue(any("VISA" in p["protocol"] or "GPIB" in p["protocol"] for p in pb["protocols"]))
            self.assertTrue(any(e["name"] == "Waveform" for e in pb["enums"]))
            self.assertTrue(len(pb["bd_comments"]) >= 1)

        same = compare_parsed(pa, pa)
        self.assertTrue(same["identical"])
        self.assertEqual(same["risk"], "none")

        diff = compare_parsed(pa, pb)
        self.assertFalse(diff["identical"])
        self.assertGreaterEqual(diff["counts"]["sections_changed"], 1)
        self.assertIn("subvis", diff["deep_diffs"])
        self.assertIn("<svg", diff["flowcharts"]["svg_a"])
        self.assertIn("<svg", diff["flowcharts"]["call_graph_svg"])
        self.assertEqual(len(diff["stage_comparison"]), 5)

    def test_xml_lvproj_diff(self) -> None:
        xml_a = b'<?xml version="1.0"?><Project LVVersion="23008000"><Item Name="Init.vi" Type="VI" URL="../Init.vi"/></Project>'
        xml_b = b'<?xml version="1.0"?><Project LVVersion="25008000"><Item Name="Init.vi" Type="VI" URL="../Init.vi"/><Item Name="Safety.vi" Type="VI" URL="../Safety.vi"/></Project>'
        pa = parse_labview_bytes(xml_a, "Rig.lvproj")
        pb = parse_labview_bytes(xml_b, "Rig.lvproj")
        rep = compare_parsed(pa, pb)
        self.assertEqual(rep["risk"], "high")
        self.assertIn("Safety.vi", rep["category_diffs"]["dependencies"]["added"])
        self.assertTrue(len(rep["text_diff"]) > 0)

    def test_folder_batch_compare(self) -> None:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            p1, p2 = pathlib.Path(d1), pathlib.Path(d2)
            (p1 / "a.lvproj").write_text("<Project/>", encoding="utf-8")
            (p2 / "a.lvproj").write_text("<Project><Item/></Project>", encoding="utf-8")
            (p2 / "b.lvlib").write_text("<Library/>", encoding="utf-8")
            res = compare_folders(p1, p2)
            self.assertTrue(res["ok"])
            self.assertEqual(res["summary"]["modified"], 1)
            self.assertEqual(res["summary"]["added"], 1)

    def test_api_endpoints(self) -> None:
        self.assertEqual(self.client.get("/").status_code, 200)
        h = self.client.get("/api/health")
        self.assertEqual(h.status_code, 200)
        self.assertTrue(h.json()["ok"])
        s = self.client.get("/api/sample").json()
        self.assertEqual(s["risk"], "high")
        ex = self.client.post("/api/explain", json={"report": s, "use_cloud": False})
        self.assertEqual(ex.status_code, 200)
        self.assertEqual(ex.json()["source"], "offline-analyzer")
        self.assertIn("Connected SubVIs", ex.json()["explanation"])
        bad_rep = self.client.post("/api/ni-report", json={"path_a": "C:/does_not_exist_a.vi", "path_b": "C:/does_not_exist_b.vi"})
        self.assertEqual(bad_rep.status_code, 400)
        tools = detect_ni_tools()
        self.assertIsInstance(tools["lvcompare_available"], bool)

    def test_single_vi_audit_and_spaghetti_rules(self) -> None:
        ex_dir = pathlib.Path(r"C:\Program Files\National Instruments\LabVIEW 2025\examples")
        sm = ex_dir / r"Design Patterns\State Machine\State Machine Fundamentals.vi"
        if not sm.is_file():
            self.skipTest("NI LabVIEW 2025 examples not installed")
        r = self.client.post("/api/single/path", json={"path": str(sm)})
        self.assertEqual(r.status_code, 200)
        j = r.json()
        self.assertTrue(j["ok"])
        self.assertIn("spaghetti", j)
        self.assertIn("<svg", j["flowchart_svg"])
        self.assertEqual(len(j["code_walkthrough"]), 5)
        self.assertIn("refactor_plan", j)
        ids = {c["id"] for c in j["vi_analyzer"]["checks"]}
        self.assertIn("BD-09", ids)
        self.assertIn("BD-10", ids)
        self.assertIn("PERF-04", ids)
        self.assertIn("BD-11", ids)
        self.assertIn("BD-12", ids)
        self.assertEqual(len(ids), 27)

    def test_v6_ate_safety_git_and_vian(self) -> None:
        s = self.client.get("/api/sample").json()
        ate = s.get("ate_safety_sheet", {})
        self.assertTrue(ate.get("has_danger_jump"))
        self.assertTrue(any(d["unit"] == "v" and d["pct_change"] == 100.0 for d in ate.get("numeric_deltas", [])))
        self.assertTrue(any(d["unit"] == "ms" and d["pct_change"] == 300.0 for d in ate.get("numeric_deltas", [])))
        bad_vian = self.client.post("/api/ni-vianalyzer", json={"config_path": "C:/nope/missing.viancfg"})
        self.assertEqual(bad_vian.status_code, 400)
        import subprocess
        with tempfile.TemporaryDirectory() as gd:
            subprocess.run(["git", "-C", gd, "init"], capture_output=True, check=True)
            subprocess.run(["git", "-C", gd, "config", "user.email", "test@example.com"], capture_output=True, check=True)
            subprocess.run(["git", "-C", gd, "config", "user.name", "Test"], capture_output=True, check=True)
            (pathlib.Path(gd) / "dummy.txt").write_text("v1", encoding="utf-8")
            subprocess.run(["git", "-C", gd, "add", "dummy.txt"], capture_output=True, check=True)
            subprocess.run(["git", "-C", gd, "commit", "-m", "init"], capture_output=True, check=True)
            r = self.client.post("/api/git/repo", json={"repo_path": gd})
            self.assertEqual(r.status_code, 200)
            self.assertTrue(r.json()["ok"])
            self.assertEqual(len(r.json()["commits"]), 1)

    def test_project_impact_blast_radius(self) -> None:
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            for nm in ("Main.vi", "Sub.vi", "Shared.ctl", "Orphan.vi", "CycA.vi", "CycB.vi"):
                (p / nm).write_bytes(b"RSRC")
            fake_map = {
                "Main.vi": ["Sub.vi"],
                "Sub.vi": ["Shared.ctl"],
                "Shared.ctl": [],
                "Orphan.vi": [],
                "CycA.vi": ["CycB.vi"],
                "CycB.vi": ["CycA.vi"],
            }
            def _fake_linker(path_obj):
                nm = pathlib.Path(path_obj).name
                deps = fake_map.get(nm, [])
                return {
                    "filename": nm,
                    "size_bytes": 1024,
                    "labview_version": "25.3.4",
                    "bd_raw_bytes": 512,
                    "revision_count": 3,
                    "subvi_inventory": {
                        "subvis": [x for x in deps if x.endswith(".vi")],
                        "vilib_subvis": [],
                        "user_subvis": [x for x in deps if x.endswith(".vi")],
                        "express_vis": [],
                        "controls_typedefs": [x for x in deps if x.endswith(".ctl")],
                        "libraries": [],
                        "dlls": [],
                    },
                }
            with patch("project_impact.parse_labview_linker_fast", side_effect=_fake_linker):
                r = self.client.post("/api/project/impact", json={"folder": str(p)})
            self.assertEqual(r.status_code, 200)
            j = r.json()
            self.assertTrue(j["ok"])
            self.assertEqual(j["summary"]["total_files"], 6)
            self.assertEqual(j["summary"]["orphan_vis"], 1)
            self.assertGreaterEqual(j["summary"]["cycles_count"], 1)
            self.assertIn("<svg", j["graph_svg"])
            by_name = {n["name"]: n for n in j["nodes"]}
            self.assertEqual(by_name["Shared.ctl"]["direct_callers"], ["Sub.vi"])
            self.assertEqual(by_name["Shared.ctl"]["indirect_callers"], ["Main.vi"])
            self.assertEqual(by_name["Shared.ctl"]["blast_radius"], 2)


if __name__ == "__main__":
    unittest.main()
