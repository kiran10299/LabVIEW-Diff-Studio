"""Unit & integration tests for LabVIEW Diff Studio v7 features."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from doc_generator import generate_docs
from history_store import get_report, list_history, save_report, trend
from instrument_flow import build_instrument_flow_svg, build_instrument_mermaid, build_instrument_profile
from sample_data import get_sample_report
from server import app
from vi_parser import parse_labview_file


class TestLabVIEWDiffStudioV7(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old_db = os.environ.get("LVDIFF_HISTORY_DB")
        os.environ["LVDIFF_HISTORY_DB"] = str(pathlib.Path(self._tmp.name) / "test_history.sqlite")
        self.client = TestClient(app)

    def tearDown(self) -> None:
        if self._old_db is None:
            os.environ.pop("LVDIFF_HISTORY_DB", None)
        else:
            os.environ["LVDIFF_HISTORY_DB"] = self._old_db
        self._tmp.cleanup()

    def test_grep_and_bad_regex(self) -> None:
        sm_dir = pathlib.Path(r"C:\Program Files\National Instruments\LabVIEW 2025\examples\Design Patterns\State Machine")
        if not sm_dir.is_dir():
            self.skipTest("NI LabVIEW 2025 examples not installed")
        r = self.client.post("/api/grep", json={"folder": str(sm_dir), "query": "Wait for Event"})
        self.assertEqual(r.status_code, 200)
        j = r.json()
        self.assertTrue(j["ok"])
        self.assertGreaterEqual(j["total_hits"], 1)
        secs = {h["section"] for f in j["results"] for h in f["hits"]}
        self.assertTrue("VCTP" in secs or "BDHb" in secs)

        bad = self.client.post("/api/grep", json={"folder": str(sm_dir), "query": "(", "regex": True})
        self.assertEqual(bad.status_code, 400)

    def test_instrument_profile_and_flowcharts(self) -> None:
        gpib = pathlib.Path(r"C:\Program Files\National Instruments\LabVIEW 2025\examples\Instrument IO\GPIB\GPIB with VISA functions.vi")
        if not gpib.is_file():
            self.skipTest("NI GPIB example not installed")
        vi = parse_labview_file(gpib)
        prof = build_instrument_profile(vi)
        names = [p["name"] for p in prof["protocols"]]
        self.assertTrue(any("VISA" in n for n in names))
        self.assertTrue(any("SCPI" in n or "GPIB" in n for n in names))
        visa = next(p for p in prof["protocols"] if "VISA" in p["name"])
        self.assertTrue(visa["explanation"])
        self.assertGreaterEqual(len(visa["steps"]), 2)
        svg = build_instrument_flow_svg(prof, "GPIB Test")
        self.assertIn("<svg", svg)
        mm = build_instrument_mermaid(prof)
        self.assertTrue(mm.startswith("sequenceDiagram"))

    def test_generate_docs(self) -> None:
        sm_dir = pathlib.Path(r"C:\Program Files\National Instruments\LabVIEW 2025\examples\Design Patterns\State Machine")
        if not sm_dir.is_dir():
            self.skipTest("NI LabVIEW 2025 examples not installed")
        out_root = pathlib.Path(self._tmp.name) / "docs"
        res = generate_docs(folder=str(sm_dir), out_root=out_root)
        self.assertTrue(res["ok"])
        md_p = pathlib.Path(res["md_path"])
        html_p = pathlib.Path(res["html_path"])
        self.assertTrue(md_p.is_file())
        self.assertTrue(html_p.is_file())
        md = md_p.read_text(encoding="utf-8")
        ht = html_p.read_text(encoding="utf-8")
        self.assertIn("Instrument & Protocol Guide", md)
        self.assertIn("## ", md)
        self.assertIn("<svg", ht)

    def test_history_store_roundtrip(self) -> None:
        rep = get_sample_report()
        rid = save_report("diff-paths", rep)
        self.assertGreaterEqual(rid, 1)
        items = list_history(limit=10, q="ATE")
        self.assertEqual(len(items), 1)
        got = get_report(rid)
        self.assertIsNotNone(got)
        self.assertEqual(got["report"]["risk"], "high")
        pts = trend(rep["vi_b"]["filename"])
        self.assertEqual(len(pts), 1)
        self.assertEqual(pts[0]["health"], rep["counts"]["health_b"])

    def test_cli_diff(self) -> None:
        ex = pathlib.Path(r"C:\Program Files\National Instruments\LabVIEW 2025\examples")
        sm = ex / r"Design Patterns\State Machine\State Machine Fundamentals.vi"
        gp = ex / r"Instrument IO\GPIB\GPIB with VISA functions.vi"
        if not (sm.is_file() and gp.is_file()):
            self.skipTest("NI LabVIEW 2025 examples not installed")
        out_json = pathlib.Path(self._tmp.name) / "cli_out.json"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "lvdiff.py"), "diff", str(sm), str(gp), "--json", str(out_json)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
        self.assertIn(proc.returncode, (0, 2))
        self.assertTrue(out_json.is_file())
        data = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertIn("instrument_diff", data)

    def test_ni_img_security(self) -> None:
        r1 = self.client.get("/api/ni-report/img", params={"dir": tempfile.gettempdir(), "name": "../x.png"})
        self.assertIn(r1.status_code, (400, 404))
        r2 = self.client.get("/api/ni-report/img", params={"dir": r"C:\Windows", "name": "a.png"})
        self.assertIn(r2.status_code, (400, 404))


if __name__ == "__main__":
    unittest.main()
