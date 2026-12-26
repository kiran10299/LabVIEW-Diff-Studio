# LabVIEW Diff Studio v7

[![CI Tests](https://github.com/kiran10299/LabVIEW-Diff-Studio/actions/workflows/ci.yml/badge.svg)](https://github.com/kiran10299/LabVIEW-Diff-Studio/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)
[![Live Showcase](https://img.shields.io/badge/Live%20Demo-kiranshivakumar.com-0ea5e9)](https://kiranshivakumar.com/labview-diff.html)

> **Live Demo & Browser `.vi` Inspector:** [https://kiranshivakumar.com/labview-diff.html](https://kiranshivakumar.com/labview-diff.html)
>
> **Complete local-first NI LabVIEW engineering workbench — Diff, LabVIEW Binary Grep, Instrument Protocol Explanations & Flowcharts, Auto-Generated Project Docs (`.md` + `.html`), SQLite History & Trends, Blast Radius, Git Diff, Built-in VI Analyzer (27 static checks), and NI `CreateComparisonReport` Snippets with Pagination, Search & Review Flags.**

![LabVIEW Diff Studio Demo](assets/demo.gif)

`git diff` only says `Binary files a.vi and b.vi differ`. **LabVIEW Diff Studio** reverse-engineers NI `RSRC` / `VCTP` / `BDHb` / `FPHb` / `LIvi` sections directly in Python (zero LabVIEW license required!) and optionally bridges native `LVCompare.exe` & `LabVIEWCLI.exe`.

## Screenshots
| Overview & ATE Safety Limits | Auto-Generated SVG Flowcharts |
|---|---|
| ![Overview](assets/screen_overview.png) | ![Flowcharts](assets/screen_flowcharts.png) |
| **Built-In VI Analyzer (27 Checks)** | **Instrument Protocols & Call Graph** |
|---|---|
| ![VI Analyzer](assets/screen_vianalyzer.png) | ![Instruments](assets/screen_instruments.png) |
| **Original NI `LabVIEWCLI` Snippets** | **Pixel-Diff Highlight Canvas** |
| ![NI Snippets](assets/screen_ni_snippets.png) | ![Pixel-Diff](assets/screen_pixeldiff.png) |

`git diff` only says `Binary files a.vi and b.vi differ`. **LabVIEW Diff Studio v2** tells you:
1. **Complete VI-A vs VI-B Inventory:** LabVIEW version, exact description, decoded **32×32 VI Icon PNG** (`icl8`/`ICON`), password-lock status (empty-MD5 aware), Front Panel controls, and Block Diagram API elements.
2. **Connected SubVI Count & Full List:** Distinguishes `<vilib>` vs user SubVIs, `.ctl` typedefs, `.lvlib`/`.lvclass`/`.llb` libraries, and native `.dll` calls — plus exact added/removed/common diffs.
3. **Architecture Classification (with Confidence % & Evidence):** Detects `DQMH`, `Actor Framework`, `QMH`, `JKI State Machine`, `Producer-Consumer`, `State Machine`, `Event-Driven UI`, `FGV / Action Engine`, `TypeDef`, or `Sequential / Utility SubVI`.
4. **Communication Protocol Stack:** Identifies `VISA/Serial`, `SCPI/GPIB`, `Modbus TCP/RTU`, `TCP/UDP`, `NI-DAQmx`, `CAN/XNET/LIN`, `HTTP/REST/WS/MQTT`, `TDMS/CSV/Excel`, `SQL`, `ActiveX/.NET/DLL`, and `Property/Invoke API`.
5. **Exact `RSRC` Binary Section Diff & XML Unified Diff:** Per-section SHA-256 hashes & byte deltas (`BDHb`, `FPHb`, `CONP`, `LIvi`, `vers`, `BDPW`, `STRG`, `VCTP`, etc.).
6. **Original NI Block Diagram / Front Panel Snippets:** Generates official HTML comparison reports and extracts PNG screenshots via `LabVIEWCLI.exe -OperationName CreateComparisonReport` (`POST /api/ni-report`), plus 1-click `LVCompare.exe`.

## Quick Start
```powershell
pip install -r requirements.txt
uvicorn server:app --host 127.0.0.1 --port 8790
```
Open **`http://127.0.0.1:8790`** — or double-click **`Start LabVIEW Diff Studio.bat`**.

Click **Try Sample ATE Diff** to explore a realistic `ATE_PowerSupply_v1.vi` → `v2.vi` regression (`State Machine → QMH`, `4 → 5` connected SubVIs, removed `PLC_EStop_Check.vi`, added `GM10_Driver.dll`, `24 V → 48 V`, shifted IP `.12 → .25`, LabVIEW `23.0.1 → 25.0.0`).

## Architecture
- `vi_parser.py` — Pure-Python NI `RSRC` parser (`b_off + rlist_off` accurate map offsets), `icl8`/`ICON` PNG decoder, `STRG` 4-byte length description reader, empty-MD5 `BDPW` check, SubVI/DLL linker extraction, architecture classifier, and protocol detector.
- `diff_engine.py` — Side-by-side summary packing, `deep_diffs` matrix, risk scoring, checklist generation, and standalone HTML / Markdown PR exports.
- `ni_bridge.py` — Auto-detects LabVIEW 2021–2025 (32/64-bit), `LVCompare.exe`, and `LabVIEWCLI.exe`; generates official reports + PNG snippets.
- `ai_debugger.py` — Deterministic offline architect review + optional Dost.ai Cloudflare Worker explanation.
- `server.py` — FastAPI backend (base64 JSON uploads on `/api/diff/upload`, local path diff, folder batch diff, `/api/ni-report`, `/api/lvcompare`, `/api/explain`, `/api/export/*`).

## v7 CLI Quality Gate (`lvdiff.py`)
```powershell
python lvdiff.py diff A.vi B.vi --fail-on-p0 --min-score 60 --max-spaghetti 70 --html report.html
python lvdiff.py explain LegacyVI.vi --md LegacyVI.md --html LegacyVI.html
python lvdiff.py grep "D:\Repo\Project" "port (502)"
python lvdiff.py doc "D:\Repo\Project"
```
Exit codes: `0` pass · `2` quality gate failed · `1` error.

## Optional `git difftool` Setup (manual)
```powershell
git config difftool.lvdiff.cmd "python <path-to-labview-diff-studio>/lvdiff.py diff \"$LOCAL\" \"$REMOTE\" --html lvdiff_report.html"
```

## Tests
```powershell
python -m unittest discover -s tests -v
```
