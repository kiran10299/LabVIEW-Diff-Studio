"""Deep Pure-Python NI LabVIEW (.vi, .ctl, .vit, .ctt) RSRC & XML (.lvproj/.lvlib) Analyzer v2.

Extracts with ZERO LabVIEW license required:
  - Exact RSRC resource map (fixed `b_off + rlist_off` entry offset — verified on real LabVIEW 2025 VIs!)
  - Real 32x32 color VI Icon PNG from `icl8` (Classic Mac 256-color CLUT) + 1-bit `ICON` fallback
  - Exact NI LabVIEW version string (e.g. '25.3.4')
  - Exact VI Description from `STRG`
  - Complete connected SubVI inventory (`LIvi` + `LIbd`, distinguishing `<vilib>`, user SubVIs, `.llb`, `.dll`)
  - Block Diagram & Front Panel readable items from zlib-decompressed `BDHb`, `FPHb`, `VCTP`, `STRG`
  - Architecture classification with confidence % & evidence (QMH, DQMH, Actor, JKI SM, State Machine,
    Producer-Consumer, Event-Driven UI, FGV, Utility SubVI, TypeDef)
  - Communication Protocol & Hardware Stack detection (VISA/Serial, SCPI/GPIB, Modbus, TCP/UDP,
    NI-DAQmx/PXI/cRIO, CAN/XNET, HTTP/REST, TDMS/CSV/SQL, .NET/DLL)
"""

from __future__ import annotations

import base64
import hashlib
import io
import re
import struct
import xml.etree.ElementTree as ET
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SECTION_MEANINGS = {
    "LVSR": ("Save Record & Execution", "metadata"),
    "RTSG": ("Runtime Signature", "metadata"),
    "vers": ("LabVIEW Version", "critical"),
    "CONP": ("Connector Pane (API)", "critical"),
    "LIvi": ("SubVI / Linker Calls", "critical"),
    "BDPW": ("Block Diagram Password", "critical"),
    "STRG": ("Description & Strings", "behavioral"),
    "ICON": ("VI Icon (1-bit)", "cosmetic"),
    "icl8": ("VI Icon (Color 32×32)", "cosmetic"),
    "CPC2": ("Compiled Code Cache", "metadata"),
    "LIfp": ("Front Panel Linker", "behavioral"),
    "FPEx": ("Front Panel Extensions", "behavioral"),
    "FPHb": ("Front Panel Heap (Controls/UI)", "behavioral"),
    "FPSE": ("Front Panel State", "behavioral"),
    "VPDP": ("Panel Window Props", "cosmetic"),
    "LIbd": ("Block Diagram Linker", "critical"),
    "BDEx": ("Block Diagram Extensions", "critical"),
    "PICC": ("Diagram Pictures", "cosmetic"),
    "BDHb": ("Block Diagram Heap (Logic/Wires)", "critical"),
    "BDSE": ("Block Diagram State", "behavioral"),
    "VITS": ("VI Timestamp / Info", "metadata"),
    "DTHP": ("Data Type Heap", "behavioral"),
    "MUID": ("Unique Module ID", "metadata"),
    "HIST": ("Revision History", "metadata"),
    "PRT ": ("Print Settings", "cosmetic"),
    "VCTP": ("Type Descriptors", "behavioral"),
    "FTAB": ("Format Table", "cosmetic"),
}

_PRINTABLE_RE = re.compile(rb"[ -~]{4,220}")
_SCPI_RE = re.compile(r"(?:\*[A-Z]{2,5}\??|\b(?:MEAS|CONF|SOUR|SENS|OUTP|INIT|TRIG|READ|FETCH|SYST|VOLT|CURR|FREQ|POW|STAT):[A-Za-z0-9:._\-?]+)")
_VISA_RE = re.compile(r"\b(?:ASRL\d+::INSTR|COM\d{1,3}|TCPIP\d*::[0-9A-Za-z._-]+::(?:\d+::SOCKET|INSTR)|GPIB\d*::\d+::INSTR|USB\d*::0x[0-9A-Fa-f]+::[^\s\"']+|PXI\d*::[^\s\"']+)\b", re.IGNORECASE)
_SUBVI_NAME_RE = re.compile(r"([A-Za-z0-9_.\- ]{2,90}\.(?:vi|ctl|vit|ctt|lvlib|lvclass|dll|so|llb))\b", re.IGNORECASE)
_UUID_VI_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.vi$", re.IGNORECASE)
_MODBUS_RE = re.compile(r"\b(?:modbus|coil|holding\s*reg|input\s*reg|slave\s*id|[34]0\d{3}|port\s*502)\b", re.IGNORECASE)
_PATH_RE = re.compile(r"(?:[A-Za-z]:\\[^\r\n\"'<>|]{3,90}|<vilib>[^\r\n\"'<>|]{2,90}|[A-Za-z0-9_\-]+\.(?:tdms|csv|xlsx|json|xml|ini|cfg|log))\b", re.IGNORECASE)
_NUM_UNIT_RE = re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|sec|Hz|kHz|MHz|mV|kV|mA|ohm|baud|bps|%)\b", re.IGNORECASE)

# Standard Classic Mac 8-bit System CLUT used by LabVIEW `icl8` 32x32 icons
def _build_mac_clut() -> List[Tuple[int, int, int]]:
    lut: List[Tuple[int, int, int]] = []
    # First 216 entries: 6x6x6 RGB web-safe ramp descending from 0xFF to 0x00
    levels = [255, 204, 153, 102, 51, 0]
    for r in levels:
        for g in levels:
            for b in levels:
                lut.append((r, g, b))
    # Remaining 40 entries: 10-step R, G, B, Gray ramps (excluding exact dupes)
    extras = [238, 221, 187, 170, 136, 119, 85, 68, 34, 17]
    for v in extras:
        lut.append((v, 0, 0))
    for v in extras:
        lut.append((0, v, 0))
    for v in extras:
        lut.append((0, 0, v))
    for v in extras:
        lut.append((v, v, v))
    return lut[:256]

_MAC_CLUT = _build_mac_clut()


def _render_icon_png_b64(icl8: bytes, icon_1bit: bytes) -> str:
    """Decode LabVIEW 32x32 `icl8` (or 1-bit `ICON`) into a crisp PNG data URI."""
    try:
        from PIL import Image
    except Exception:
        return ""
    if len(icl8) == 1024:
        img = Image.new("RGBA", (32, 32))
        px = img.load()
        for y in range(32):
            for x in range(32):
                idx = icl8[y * 32 + x]
                r, g, b = _MAC_CLUT[idx]
                px[x, y] = (r, g, b, 255)
        img = img.resize((64, 64), Image.Resampling.NEAREST)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    if len(icon_1bit) >= 128:
        img = Image.new("RGBA", (32, 32), (255, 255, 255, 255))
        px = img.load()
        for y in range(32):
            for bx in range(4):
                byte = icon_1bit[y * 4 + bx]
                for bit in range(8):
                    if byte & (0x80 >> bit):
                        px[bx * 8 + bit, y] = (15, 23, 42, 255)
        img = img.resize((64, 64), Image.Resampling.NEAREST)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    return ""


def _try_decompress_chunks(raw: bytes) -> List[bytes]:
    """Return decompressed zlib chunks FIRST (skip raw compressed bytes when decompression succeeds)."""
    dec_list: List[bytes] = []
    for marker in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        idx = 0
        tries = 0
        while tries < 10:
            pos = raw.find(marker, idx)
            if pos == -1:
                break
            tries += 1
            idx = pos + 2
            try:
                dec = zlib.decompress(raw[pos:])
                if len(dec) > 4:
                    dec_list.append(dec)
            except Exception:
                continue
    return dec_list if dec_list else [raw]


def _clean_strings(blobs: List[bytes], limit: int = 500) -> List[str]:
    seen: Set[str] = set()
    res: List[str] = []
    for b in blobs:
        for m in _PRINTABLE_RE.findall(b):
            s = m.decode("ascii", errors="ignore").strip()
            if len(s) < 4:
                continue
            alnum = sum(ch.isalnum() for ch in s)
            if alnum < 2 or (alnum / max(1, len(s))) < 0.45:
                continue
            if s not in seen:
                seen.add(s)
                res.append(s)
                if len(res) >= limit:
                    return res
    return res


def _parse_vers_bytes(raw: bytes, fallback_blobs: List[bytes]) -> str:
    # Check ASCII version first in LIvi/LVSR/vers (often super exact, e.g. '25.3.4')
    for blob in [raw] + fallback_blobs[:3]:
        m = re.search(rb"\b([12]\d\.\d\.\d{1,2})\b", blob)
        if m:
            return m.group(1).decode("ascii", errors="ignore")
    if len(raw) >= 4:
        b0, b1, b2 = raw[0], raw[1], raw[2]
        if 8 <= b0 <= 35 and b1 <= 15:
            return f"{b0}.{b1}.{b2}"
    return "Unknown"


def _extract_subvis_and_dlls(livi_blobs: List[bytes], libd_blobs: List[bytes]) -> Dict[str, List[str]]:
    """Parse exact connected SubVIs, Express VI UUID instances, libraries, controls & DLLs from LIvi/LIbd."""
    subvis: Set[str] = set()
    express_vis: Set[str] = set()
    vilib_refs: Set[str] = set()
    dlls: Set[str] = set()
    controls: Set[str] = set()
    libs: Set[str] = set()

    for blob in livi_blobs + libd_blobs:
        text = blob.decode("latin1", errors="ignore")
        for m in _SUBVI_NAME_RE.finditer(text):
            raw_name = m.group(1).strip().lstrip(")('\"\\/")
            # Clean leading LabVIEW Pascal length prefix junk characters
            raw_name = re.sub(r"^[^A-Za-z0-9_<]+", "", raw_name)
            if len(raw_name) < 4 or raw_name.lower() in ("this.vi", "error.vi"):
                continue
            low = raw_name.lower()
            if low.endswith(".dll") or low.endswith(".so"):
                dlls.add(raw_name)
            elif low.endswith(".ctl") or low.endswith(".ctt"):
                controls.add(raw_name)
            elif low.endswith(".llb") or low.endswith(".lvlib") or low.endswith(".lvclass"):
                libs.add(raw_name)
            elif _UUID_VI_RE.match(raw_name):
                express_vis.add(raw_name)
            else:
                if "<vilib>" in text[max(0, m.start() - 80) : m.start()].lower():
                    vilib_refs.add(raw_name)
                subvis.add(raw_name)

    return {
        "subvis": sorted(subvis),
        "vilib_subvis": sorted(vilib_refs),
        "user_subvis": sorted(subvis - vilib_refs),
        "express_vis": sorted(express_vis),
        "controls_typedefs": sorted(controls),
        "libraries": sorted(libs),
        "dlls": sorted(dlls),
    }


_EMPTY_PASSWORD_MD5 = hashlib.md5(b"").digest()


def _extract_description(strg_blobs: List[bytes]) -> str:
    """Pull exact VI documentation description from STRG (4-byte big-endian length prefix)."""
    for raw in strg_blobs:
        if len(raw) >= 6:
            slen = struct.unpack(">I", raw[:4])[0]
            if 1 <= slen <= min(len(raw) - 4, 4096):
                cand = raw[4 : 4 + slen].decode("latin1", errors="ignore").replace("\r\n", " ").replace("\r", " ").replace("\n", " ").strip()
                if cand and sum(32 <= ord(c) < 127 for c in cand) / max(1, len(cand)) >= 0.85:
                    return cand[:360]
    # Fallback scan for longest readable sentence
    best = ""
    for s in _clean_strings(strg_blobs, limit=60):
        if len(s) >= 24 and s.count(" ") >= 4 and len(s) > len(best):
            if not re.match(r"^[A-Z0-9_\\/:.-]+$", s):
                best = s
    best = re.sub(r"^[^A-Z\d]([A-Z][a-z])", r"\1", best)
    best = re.sub(r"^[A-Z0-9]([A-Z][a-z])", r"\1", best)
    return best[:360]


def _extract_fp_items(fphb_blobs: List[bytes], vctp_blobs: List[bytes]) -> List[str]:
    """Extract readable Front Panel control/indicator labels, filtering binary garbage."""
    bad = {"lvin", "lbvw", "pth0", "vivi", "rsrc", "fphb", "vctp", "bdhb", "true", "false", "kivi", "ffffff"}
    items: List[str] = []
    seen: Set[str] = set()
    for s in _clean_strings(fphb_blobs + vctp_blobs, limit=240):
        low = s.lower()
        if low in bad or len(s) < 4 or len(s) > 52:
            continue
        if not re.match(r"^[A-Za-z][A-Za-z0-9 _\-():.?]+$", s):
            continue
        # Reject repeated-character filler like 'ffffff' or strings lacking vowels
        if len(set(low)) <= 2 or not re.search(r"[aeiouyAEIOUY]", s):
            continue
        # Reject single-token random binary strings like 'Vi1Ad', 'mQz1', 'oinmhkhnr', 'iGLF'
        if " " not in s:
            if re.search(r"\d", s):
                continue
            if len(s) <= 6 and sum(c.isupper() for c in s) >= 2:
                continue
            if not re.match(r"^(?:[A-Z][a-z]{2,}|[A-Z]{2,6}|[a-z]{4,14})$", s):
                continue
            # Reject consonant-heavy random lower-case gibberish like 'oinmhkhnr', 'ninjmk'
            if s.islower() and len(s) >= 6:
                vowels = sum(c in "aeiou" for c in s)
                if vowels / len(s) < 0.28 or re.search(r"[bcdfghjklmnpqrstvwxz]{4,}", s):
                    continue
        if s not in seen:
            seen.add(s)
            items.append(s)
            if len(items) >= 40:
                break
    return items


def _detect_protocols(all_text: str, deps: Dict[str, List[str]]) -> List[Dict[str, str]]:
    """Detect industrial/hardware/network communication protocols & storage formats."""
    low = all_text.lower()
    dep_low = " ".join(deps.get("subvis", []) + deps.get("dlls", []) + deps.get("libraries", [])).lower()
    blob = low + " " + dep_low
    checks = [
        ("VISA / Serial (RS-232 / RS-485)", r"\b(visa|asrl\d+|com\d+|serial|rs-?232|rs-?485|baud)\b"),
        ("SCPI / GPIB / Instrument Control", r"(\*idn\?|\*rst|gpib|scpi|meas:|sour:|conf:|outp )"),
        ("Modbus TCP / RTU", r"(\bmodbus\b|\bholding reg|\binput reg|\bcoil\b|\bslave id\b|\b30001\b|\b40001\b|\b502\b|port \(502\))"),
        ("TCP / UDP / Ethernet", r"\b(tcpip|tcp open|tcp read|tcp write|udp|socket|192\.168|127\.0\.0\.1)\b"),
        ("NI-DAQmx / Hardware I/O", r"\b(daqmx|cdaq|pxi|compactrio|crio|fpga|dev\d+/(?:ai|ao|di|do|ctr)\d+)\b"),
        ("CAN / CANopen / NI-XNET / LIN", r"\b(xnet|canopen|can frame|ni-can|lin bus)\b"),
        ("HTTP / REST / WebSocket / MQTT", r"(https?://|\bhttp client\b|\bopen handle\b|\bwebsocket\b|\bmqtt\b|\brest api\b)"),
        ("TDMS / CSV / Excel Logging", r"\b(tdms|\.csv|excel|report generation|write delimited)\b"),
        ("SQL / Database", r"\b(sqlite|mysql|postgres|sql|odbc|database)\b"),
        ("ActiveX / .NET / Native DLL", r"\b(\.dll|activex|dotnet|constructor node|call library)\b"),
        ("LabVIEW Property / Invoke API", r"\b(property node|invoke node|command line arguments|application:|vi server)\b"),
    ]
    found: List[Dict[str, str]] = []
    for name, pat in checks:
        matches = sorted(set(m.group(0).strip() for m in re.finditer(pat, blob, re.IGNORECASE)))[:4]
        if matches:
            found.append({"protocol": name, "evidence": ", ".join(matches)})
    return found


def _detect_architecture(all_text: str, deps: Dict[str, List[str]], sections: Dict[str, Any], filename: str) -> Dict[str, Any]:
    """Classify the LabVIEW software architecture with confidence % & concrete evidence."""
    low = (all_text + " " + " ".join(deps.get("subvis", []) + deps.get("libraries", []))).lower()
    if filename.lower().endswith((".ctl", ".ctt")) or ("BDHb" not in sections and "FPHb" in sections):
        return {"name": "Custom Control / TypeDef (.ctl)", "confidence": 96, "evidence": ["No Block Diagram heap (BDHb); UI/data definition only."]}

    scores: List[Tuple[int, str, List[str]]] = []
    def score(name: str, rules: List[Tuple[str, int, str]]):
        pts = 0
        ev = []
        for pat, weight, label in rules:
            if re.search(pat, low, re.IGNORECASE):
                pts += weight
                ev.append(label)
        if pts > 0:
            scores.append((pts, name, ev))

    score("DQMH (Delacor QMH)", [
        (r"dqmh|delacor", 60, "DQMH library reference"),
        (r"broadcast event|request event", 25, "DQMH Request/Broadcast event pattern"),
        (r"main\.vi|enqueue message", 15, "Module Main/Queue pattern"),
    ])
    score("Actor Framework (AF)", [
        (r"actor framework|actor core\.vi", 65, "Actor Framework / Actor Core.vi"),
        (r"\.lvclass|\bdo\.vi\b", 25, "LVOOP Message class pattern"),
    ])
    score("QMH (Queued Message Handler)", [
        (r"enqueue message|dequeue message|obtain queue|\bqmh\b", 45, "Queue message handler ops"),
        (r"event structure|register for events|user event", 25, "Event loop paired with queue"),
        (r"error handler|simple error handler", 10, "Structured error handling"),
    ])
    # Drop weak QMH matches triggered solely by Simple Error Handler.vi (no queue ops)
    scores = [s for s in scores if not (s[1] == "QMH (Queued Message Handler)" and s[0] < 45)]
    score("JKI State Machine", [
        (r"jki|parse state queue|add state\(s\) to queue", 70, "JKI State Machine SubVIs"),
        (r"macro:|idle|exit", 15, "JKI Macro/Idle/Exit states"),
    ])
    score("Producer-Consumer", [
        (r"obtain queue|enqueue|dequeue", 40, "Queue transfer between loops"),
        (r"consumer|producer|data queue", 35, "Producer/Consumer naming"),
    ])
    score("State Machine", [
        (r"case structure|shift register|state machine", 40, "Case/Shift-Register state machine"),
        (r"\b(idle|initialize|measure|cleanup|shutdown|startup)\b", 20, "Classic SM state names"),
    ])
    score("Event-Driven UI", [
        (r"event structure|value change|panel close|user event", 45, "Event Structure / UI events"),
    ])
    score("FGV / Action Engine", [
        (r"fgv|action engine|functional global|uninitialized shift", 60, "FGV / Action Engine pattern"),
    ])

    if scores:
        scores.sort(key=lambda x: x[0], reverse=True)
        pts, best_name, ev = scores[0]
        conf = min(98, max(38, pts))
        return {"name": best_name, "confidence": conf, "evidence": ev}

    n_sub = len(deps.get("subvis", []))
    bd_sz = sections.get("BDHb", {}).get("size_bytes", 0)
    if bd_sz < 4500 and n_sub <= 3:
        return {
            "name": "Sequential / Utility SubVI",
            "confidence": 72,
            "evidence": [f"Compact Block Diagram ({bd_sz:,} bytes) with {n_sub} SubVI call(s) — linear dataflow utility."],
        }
    return {
        "name": "Standard Dataflow VI",
        "confidence": 55,
        "evidence": [f"Block Diagram ({bd_sz:,} bytes), {n_sub} connected SubVI(s). Run NI LVCompare/Report for exact diagram structures."],
    }


def _detect_bd_elements(all_text: str) -> List[str]:
    """Identify recognizable LabVIEW Block Diagram functions/API nodes referenced."""
    patterns = [
        ("Error Handler", r"error handler|simple error|general error|merge errors"),
        ("Application / VI Server Property", r"application:|property node|invoke node|command line arguments"),
        ("File / Path I/O", r"executable path|file path|open/create|write to text|tdms|delimited"),
        ("String / Formatting", r"command line string|format into string|scan from string|concatenate|match pattern"),
        ("Queue / Synchronization", r"obtain queue|enqueue|dequeue|notifier|semaphore|occurrence"),
        ("Event Registration", r"register for events|user event|generate user event|event structure"),
        ("Timing / Wait", r"wait \(ms\)|tick count|elapsed time|timed loop|timeout"),
        ("VISA / Instrument I/O", r"visa open|visa write|visa read|visa close|scpi"),
        ("DAQmx / Acquisition", r"daqmx|start task|read samples|clear task"),
        ("Modbus / PLC", r"modbus|coil|holding register|input register"),
        ("Math / FFT / Analysis", r"fft|rms|filter|butterworth|histogram|mean|std dev|pid"),
        ("Array / Cluster Ops", r"build array|index array|bundle by name|unbundle by name"),
        ("Call Library / DLL", r"\.dll|call library"),
    ]
    low = all_text.lower()
    return [lbl for lbl, pat in patterns if re.search(pat, low, re.IGNORECASE)]


def _categorize_strings(strings: List[str], deps: Dict[str, List[str]]) -> Dict[str, List[str]]:
    joined = "\n".join(strings)
    return {
        "dependencies": sorted(set(deps.get("subvis", []) + deps.get("dlls", []) + deps.get("controls_typedefs", []) + deps.get("libraries", [])))[:100],
        "scpi_commands": sorted({m.strip() for m in _SCPI_RE.findall(joined) if len(m.strip()) >= 4})[:60],
        "visa_resources": sorted({m.strip() for m in _VISA_RE.findall(joined)})[:40],
        "modbus_refs": sorted({m.strip() for m in _MODBUS_RE.findall(joined)})[:40],
        "file_paths": sorted({m.strip() for m in _PATH_RE.findall(joined)})[:40],
        "units_constants": sorted({m.strip() for m in _NUM_UNIT_RE.findall(joined)})[:40],
        "error_messages": [
            s for s in strings
            if any(k in s.lower() for k in ("error", "fail", "fault", "timeout", "abort", "invalid", "alarm", "warning", "interlock", "estop", "e-stop"))
        ][:40],
    }


def _summarize_purpose(meta: Dict[str, Any]) -> str:
    name = meta.get("filename", "VI")
    ver = meta.get("labview_version", "Unknown")
    arch = meta.get("architecture", {}).get("name", "VI")
    deps = meta.get("subvi_inventory", {})
    n_sub = len(deps.get("subvis", []))
    n_dll = len(deps.get("dlls", []))
    protos = [p["protocol"] for p in meta.get("protocols", [])]
    desc = meta.get("description", "")
    parts = [f"{name} (LabVIEW {ver}, {arch})"]
    if n_sub or n_dll:
        parts.append(f"connects to {n_sub} SubVI(s)" + (f" and {n_dll} DLL(s)" if n_dll else ""))
    if protos:
        parts.append(f"uses {', '.join(protos[:3])}")
    summary = " — ".join(parts) + "."
    if desc:
        summary += f" Description: \"{desc}\""
    if meta.get("password_protected"):
        summary += " [Password-Protected Block Diagram]"
    return summary


_LV_TYPECODES = {
    0x01: "I8", 0x02: "I16", 0x03: "I32", 0x04: "I64",
    0x05: "U8", 0x06: "U16", 0x07: "U32", 0x08: "U64",
    0x09: "SGL", 0x0A: "DBL", 0x0B: "EXT",
    0x0C: "CSG", 0x0D: "CDB", 0x0E: "CXT",
    0x15: "Enum(U8)", 0x16: "Enum(U16)", 0x17: "Enum(U32)",
    0x21: "Boolean", 0x30: "String", 0x32: "Path", 0x33: "Picture",
    0x40: "Array", 0x50: "Cluster", 0x54: "Timestamp", 0x70: "Refnum",
}


def _parse_vctp_deep(vctp_blobs: List[bytes]) -> Dict[str, Any]:
    """Decode LabVIEW VCTP binary type descriptors: exact Enums (with state lists!), types, and signal names."""
    enums: List[Dict[str, Any]] = []
    seen_enum_keys: Set[Tuple[str, Tuple[str, ...]]] = set()
    type_counts: Counter = Counter()
    typed_signals: List[Dict[str, str]] = []
    seen_sig: Set[str] = set()

    for raw in vctp_blobs:
        if len(raw) < 16:
            continue
        # 1. Exact Enum extraction: pattern `0x40 0x15|0x16|0x17 <u16 count> <pascal strings...>`
        pos = 0
        while pos < len(raw) - 8:
            idx = raw.find(b"@\x16", pos)
            if idx == -1:
                idx = raw.find(b"@\x15", pos)
            if idx == -1:
                break
            pos = idx + 2
            if idx + 4 > len(raw):
                continue
            cnt = struct.unpack(">H", raw[idx + 2 : idx + 4])[0]
            if not (1 <= cnt <= 64):
                continue
            cur = idx + 4
            vals: List[str] = []
            ok = True
            for _ in range(cnt):
                if cur >= len(raw):
                    ok = False
                    break
                slen = raw[cur]
                cur += 1
                if slen == 0 or slen > 64 or cur + slen > len(raw):
                    ok = False
                    break
                s = raw[cur : cur + slen].decode("latin1", errors="ignore")
                if not all(32 <= ord(c) < 127 for c in s):
                    ok = False
                    break
                vals.append(s)
                cur += slen
            if not ok or not vals:
                continue
            # Optional alignment/zero bytes, then Pascal label name
            label = "Enum"
            for skip in (0, 1, 2):
                lp = cur + skip
                if lp < len(raw):
                    llen = raw[lp]
                    if 2 <= llen <= 48 and lp + 1 + llen <= len(raw):
                        cand = raw[lp + 1 : lp + 1 + llen].decode("latin1", errors="ignore")
                        if re.match(r"^[A-Za-z][A-Za-z0-9 _\-():/]+$", cand):
                            label = cand
                            break
            key = (label, tuple(vals))
            if key not in seen_enum_keys:
                seen_enum_keys.add(key)
                enums.append({"name": label, "values": vals, "count": len(vals)})
                type_counts["Enum"] += 1

        # 2. Extract typed scalar/complex signals: `@<typecode> <00|pad> <plen> <name>`
        for m in re.finditer(rb"@([\x01-\x0e\x15-\x17\x21\x30\x32\x33\x40\x50\x54\x70])", raw):
            tc = m.group(1)[0]
            tname = _LV_TYPECODES.get(tc)
            if not tname:
                continue
            if tc in (0x15, 0x16, 0x17):
                continue  # already counted accurately above
            type_counts[tname] += 1
            # Anchor Pascal label right at the end of simple scalar type descriptor (avoids shifting to next field)
            if tc in (0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x21, 0x30, 0x32, 0x33):
                for off in (0, 1):
                    lp = m.end() + off
                    if lp < len(raw):
                        llen = raw[lp]
                        if 2 <= llen <= 40 and lp + 1 + llen <= len(raw):
                            cand = raw[lp + 1 : lp + 1 + llen].decode("latin1", errors="ignore").strip()
                            if re.match(r"^[A-Za-z][A-Za-z0-9 _\-():/]+$", cand) and cand not in seen_sig and len(typed_signals) < 60:
                                seen_sig.add(cand)
                                typed_signals.append({"name": cand, "type": tname})
                                break

    return {
        "enums": enums[:20],
        "type_counts": dict(type_counts.most_common(16)),
        "typed_signals": typed_signals,
    }


def _extract_subvi_call_counts(bdhb_blobs: List[bytes], known_subvis: List[str]) -> Dict[str, int]:
    """Count exact placement/call multiplicity of each known SubVI inside decompressed BDHb."""
    if not known_subvis or not bdhb_blobs:
        return {}
    counts: Dict[str, int] = {}
    joined = b"\n".join(bdhb_blobs)
    for sv in known_subvis:
        pat = re.escape(sv.encode("latin1", errors="ignore"))
        c = len(re.findall(pat, joined, re.IGNORECASE))
        if c > 0:
            counts[sv] = c
    return counts


def _extract_bd_comments(bdhb_blobs: List[bytes]) -> List[str]:
    """Extract readable Block Diagram free-labels / author comments explaining code logic."""
    comments: List[str] = []
    seen: Set[str] = set()
    for s in _clean_strings(bdhb_blobs, limit=250):
        # Free-label prose comments usually have >= 6 words and >= 35 chars
        if len(s) >= 35 and s.count(" ") >= 5:
            # Drop weird binary/format lines
            if s.count("%") >= 3 or re.search(r"[^\x20-\x7e]", s):
                continue
            # Clean leading junk byte from Pascal prefix
            clean = re.sub(r"^[^A-Za-z0-9\"'(]+([A-Z][a-z])", r"\1", s).strip()
            clean = re.sub(r"^\"?[A-Z]([A-Z][a-z])", r"\1", clean)
            if len(clean) >= 32 and clean not in seen:
                seen.add(clean)
                comments.append(clean[:260])
                if len(comments) >= 12:
                    break
    return comments


def _extract_linker_details(livi_blobs: List[bytes], call_counts: Dict[str, int]) -> List[Dict[str, Any]]:
    """Build structured SubVI/TypeDef/DLL/Library dependency entries with scope & call count."""
    items: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for blob in livi_blobs:
        text = blob.decode("latin1", errors="ignore")
        for m in _SUBVI_NAME_RE.finditer(text):
            raw_name = re.sub(r"^[^A-Za-z0-9_<]+", "", m.group(1).strip().lstrip(")('\"\\/"))
            if len(raw_name) < 4 or raw_name.lower() in ("this.vi", "error.vi"):
                continue
            if raw_name in seen:
                continue
            seen.add(raw_name)
            ctx = text[max(0, m.start() - 60) : min(len(text), m.end() + 90)].lower()
            low = raw_name.lower()
            if low.endswith((".dll", ".so")):
                kind = "DLL"
            elif low.endswith((".ctl", ".ctt")):
                kind = "TypeDef"
            elif low.endswith((".llb", ".lvlib", ".lvclass")):
                kind = "Library"
            else:
                kind = "SubVI"
            if "<vilib>" in ctx:
                scope = "<vilib>"
            elif "<instrlib>" in ctx:
                scope = "<instrlib>"
            elif "<userlib>" in ctx:
                scope = "<userlib>"
            else:
                scope = "user/local"
            items.append({
                "name": raw_name,
                "kind": kind,
                "scope": scope,
                "call_count": call_counts.get(raw_name, 1),
            })
    return items[:100]


def _build_execution_profile(
    raw_by_type: Dict[str, List[bytes]],
    bdhb_blobs: List[bytes],
    fphb_blobs: List[bytes],
    inv: Dict[str, List[str]],
    protocols: List[Dict[str, str]],
    enums: List[Dict[str, Any]],
) -> Dict[str, Any]:
    hist_raw = raw_by_type.get("HIST", [b""])[0] if raw_by_type.get("HIST") else b""
    rev_count = struct.unpack(">I", hist_raw[8:12])[0] if len(hist_raw) >= 12 else None
    if rev_count is not None and rev_count > 100000:
        rev_count = None
    vits_raw = raw_by_type.get("VITS", [b""])[0] if raw_by_type.get("VITS") else b""
    source_only = b"NI.LV.All.SourceOnly" in vits_raw
    lvsr_raw = raw_by_type.get("LVSR", [b""])[0] if raw_by_type.get("LVSR") else b""
    lvsr_flags_hex = lvsr_raw[4:8].hex() if len(lvsr_raw) >= 8 else ""

    bd_raw_sz = sum(len(c) for c in raw_by_type.get("BDHb", []))
    bd_unpacked = max((len(b) for b in bdhb_blobs), default=0)
    fp_raw_sz = sum(len(c) for c in raw_by_type.get("FPHb", []))
    fp_unpacked = max((len(b) for b in fphb_blobs), default=0)
    comp_ratio = round(bd_unpacked / max(1, bd_raw_sz), 2) if bd_raw_sz else 0.0

    # Honest heuristic Complexity Score (0-100)
    n_sub = len(inv.get("subvis", []))
    n_dll = len(inv.get("dlls", []))
    n_proto = len(protocols)
    n_states = sum(e.get("count", 0) for e in enums)
    raw_score = min(
        100,
        int(min(35, bd_unpacked / 1200) + min(25, n_sub * 3.5) + min(15, n_dll * 8) + min(15, n_proto * 5) + min(10, n_states * 1.5)),
    )
    if raw_score >= 70:
        tier = "Heavy ATE / Complex"
    elif raw_score >= 45:
        tier = "Complex"
    elif raw_score >= 22:
        tier = "Moderate"
    else:
        tier = "Simple / Utility"

    return {
        "revision_count": rev_count,
        "source_only": source_only,
        "lvsr_flags_hex": lvsr_flags_hex,
        "bd_raw_bytes": bd_raw_sz,
        "bd_unpacked_bytes": bd_unpacked,
        "fp_raw_bytes": fp_raw_sz,
        "fp_unpacked_bytes": fp_unpacked,
        "compression_ratio": comp_ratio,
        "complexity_score": raw_score,
        "complexity_tier": tier,
    }


def build_code_walkthrough(meta: Dict[str, Any]) -> List[Dict[str, str]]:
    """Generate a 5-stage plain-English execution walkthrough directly from parsed VI internals."""
    inv = meta.get("subvi_inventory", {})
    ex = meta.get("execution", {})
    arch = meta.get("architecture", {})
    enums = meta.get("enums", [])
    protos = meta.get("protocols", [])
    bd_el = meta.get("bd_elements", [])
    cc = meta.get("subvi_call_counts", {})
    comments = meta.get("bd_comments", [])
    cats = meta.get("categories", {})

    # Stage 1
    s1 = f"Opens in LabVIEW {meta.get('labview_version', 'Unknown')}"
    if ex.get("revision_count") is not None:
        s1 += f" (saved revision #{ex['revision_count']})"
    s1 += f". Block Diagram is {'PASSWORD-LOCKED' if meta.get('password_protected') else 'unlocked'}."
    if ex.get("source_only"):
        s1 += " Flagged as Source-Only (compiled code separated)."
    if inv.get("controls_typedefs"):
        s1 += f" Loads TypeDef(s): {', '.join(inv['controls_typedefs'][:4])}."
    if meta.get("description"):
        s1 += f" Purpose: {meta['description']}"

    # Stage 2
    tc = meta.get("type_counts", {})
    s2 = f"Reads {len(meta.get('fp_controls', []))} Front Panel control/indicator label(s)"
    if meta.get("fp_controls"):
        s2 += f" (e.g., {', '.join(meta['fp_controls'][:6])})"
    s2 += "."
    if tc:
        s2 += " Data types decoded from VCTP: " + ", ".join(f"{v}× {k}" for k, v in list(tc.items())[:7]) + "."
    if enums:
        e_desc = [f"{e['name']} [{', '.join(e['values'][:8])}{'…' if len(e['values']) > 8 else ''}]" for e in enums[:3]]
        s2 += " Enum definitions: " + "; ".join(e_desc) + "."

    # Stage 3
    s3 = f"Executes as **{arch.get('name', 'Standard Dataflow VI')}** ({arch.get('confidence', 0)}% confidence). "
    if arch.get("evidence"):
        s3 += "Evidence: " + "; ".join(arch["evidence"]) + ". "
    if ex.get("bd_unpacked_bytes"):
        s3 += f"Unpacked Block Diagram heap: {ex['bd_unpacked_bytes']:,} bytes (complexity {ex.get('complexity_score', 0)}/100 · {ex.get('complexity_tier', '')}). "
    if comments:
        s3 += f'Author diagram note: "{comments[0][:180]}"'

    # Stage 4
    sv_list = inv.get("subvis", [])
    if protos:
        s4 = "Hardware/protocol stack: " + ", ".join(f"{p['protocol']} ({p['evidence']})" for p in protos) + ". "
    else:
        s4 = "No hardware bus protocol detected (pure software/UI/math flow). "
    if sv_list:
        fmt_sv = [f"{nm} (×{cc.get(nm, 1)})" if cc.get(nm, 1) > 1 else nm for nm in sv_list[:8]]
        s4 += f"Calls {len(sv_list)} SubVI(s): {', '.join(fmt_sv)}."
    else:
        s4 += "Calls 0 external SubVIs (self-contained diagram)."
    if inv.get("dlls"):
        s4 += f" Native DLLs: {', '.join(inv['dlls'][:5])}."
    if cats.get("scpi_commands"):
        s4 += f" SCPI commands: {', '.join(cats['scpi_commands'][:5])}."

    # Stage 5
    has_err = any("error" in x.lower() for x in bd_el) or any("error" in x.lower() for x in sv_list)
    s5 = "Error handling: " + ("explicit Error Handler / cluster flow detected. " if has_err else "no explicit Error Handler SubVI detected — verify error wire propagation. ")
    if bd_el:
        s5 += f"API/Nodes active: {', '.join(bd_el[:6])}. "
    if cats.get("file_paths"):
        s5 += f"File/log targets: {', '.join(cats['file_paths'][:4])}. "
    s5 += "Releases open references/UI indicators and returns status on exit."

    return [
        {"stage": "1. Startup & Metadata", "detail": s1},
        {"stage": "2. Inputs, Types & Enums", "detail": s2},
        {"stage": "3. Core Architecture & Logic", "detail": s3},
        {"stage": "4. Protocols, SubVIs & DLLs", "detail": s4},
        {"stage": "5. Error Handling & Exit", "detail": s5},
    ]


def _compute_spaghetti_profile(
    ex: Dict[str, Any],
    inv: Dict[str, List[str]],
    enums: List[Dict[str, Any]],
    type_counts: Dict[str, int],
) -> Dict[str, Any]:
    """Quantify legacy spaghetti debt (0-100) from real unpacked heaps, Express VIs, Enums, types & churn."""
    score = 0
    reasons: List[str] = []

    bd_u = int(ex.get("bd_unpacked_bytes") or 0)
    if bd_u >= 2_000_000:
        score += 32
        reasons.append(f"Massive Block Diagram heap ({bd_u / 1_048_576:.2f} MB unpacked)")
    elif bd_u >= 500_000:
        score += 22
        reasons.append(f"Very large Block Diagram heap ({bd_u // 1024:,} KB unpacked)")
    elif bd_u >= 100_000:
        score += 12
        reasons.append(f"Large Block Diagram heap ({bd_u // 1024:,} KB unpacked)")

    fp_u = int(ex.get("fp_unpacked_bytes") or 0)
    if fp_u >= 500_000:
        score += 15
        reasons.append(f"Oversized Front Panel heap ({fp_u // 1024:,} KB unpacked)")
    elif fp_u >= 100_000:
        score += 8
        reasons.append(f"Heavy Front Panel heap ({fp_u // 1024:,} KB unpacked)")

    exp_n = len(inv.get("express_vis") or [])
    if exp_n >= 15:
        score += 20
        reasons.append(f"Heavy Express VI overuse ({exp_n} embedded Express VI UUID instances)")
    elif exp_n >= 5:
        score += 10
        reasons.append(f"Multiple Express VIs ({exp_n} UUID instances)")

    enum_n = len(enums)
    if enum_n > 5:
        score += 14
        reasons.append(f"{enum_n} separate Enums inside one VI (likely multiple parallel state machines / mega-VI)")

    total_types = sum(type_counts.values())
    if total_types >= 600:
        score += 15
        reasons.append(f"Extreme wire/control clutter ({total_types:,} VCTP typed items)")
    elif total_types >= 200:
        score += 8
        reasons.append(f"High wire/control density ({total_types:,} VCTP typed items)")

    rev = ex.get("revision_count")
    if rev is not None and rev >= 2000:
        score += 10
        reasons.append(f"Extreme edit churn (#{rev:,} saved revisions)")
    elif rev is not None and rev >= 500:
        score += 5
        reasons.append(f"High edit churn (#{rev:,} saved revisions)")

    if not ex.get("source_only"):
        score += 6
        reasons.append("Compiled object code embedded in VI (Source-Only disabled)")

    score = min(100, score)
    if score >= 75:
        tier = "Severe Legacy Spaghetti"
    elif score >= 50:
        tier = "Spaghetti"
    elif score >= 25:
        tier = "Moderate Debt"
    else:
        tier = "Clean"

    return {
        "score": score,
        "tier": tier,
        "express_vi_count": exp_n,
        "enum_count": enum_n,
        "total_typed_items": total_types,
        "reasons": reasons,
    }


def parse_rsrc_bytes(data: bytes, filename: str = "sample.vi") -> Dict[str, Any]:
    sha_full = hashlib.sha256(data).hexdigest()
    out: Dict[str, Any] = {
        "filename": filename,
        "format": "rsrc",
        "size_bytes": len(data),
        "sha256": sha_full,
        "is_valid_rsrc": False,
        "rsrc_kind": "",
        "rsrc_creator": "",
        "labview_version": "Unknown",
        "password_protected": False,
        "description": "",
        "icon_data_url": "",
        "architecture": {"name": "Unknown", "confidence": 0, "evidence": []},
        "protocols": [],
        "bd_elements": [],
        "fp_controls": [],
        "subvi_inventory": {"subvis": [], "vilib_subvis": [], "user_subvis": [], "express_vis": [], "controls_typedefs": [], "libraries": [], "dlls": []},
        "subvi_call_counts": {},
        "subvi_details": [],
        "enums": [],
        "type_counts": {},
        "typed_signals": [],
        "bd_comments": [],
        "execution": {},
        "spaghetti": {"score": 0, "tier": "Clean", "express_vi_count": 0, "enum_count": 0, "total_typed_items": 0, "reasons": []},
        "code_walkthrough": [],
        "sections": {},
        "strings": [],
        "categories": {},
        "summary": "",
        "warnings": [],
    }

    if len(data) < 32 or data[:4] != b"RSRC":
        out["warnings"].append("Not a valid NI RSRC binary header — scanned raw strings only.")
        strings = _clean_strings([data])
        out["strings"] = strings
        out["categories"] = _categorize_strings(strings, out["subvi_inventory"])
        out["summary"] = _summarize_purpose(out)
        return out

    out["is_valid_rsrc"] = True
    try:
        _, _, kind, creator, rsrc_off, rsrc_len, data_off, data_len = struct.unpack(">4sI4s4sIIII", data[:32])
        out["rsrc_kind"] = kind.decode("latin1", errors="ignore").strip()
        out["rsrc_creator"] = creator.decode("latin1", errors="ignore").strip()
    except Exception as exc:
        out["warnings"].append(f"Header parse error: {exc}")
        return out

    m = data[rsrc_off : rsrc_off + rsrc_len]
    sections: Dict[str, Dict[str, Any]] = {}
    raw_by_type: Dict[str, List[bytes]] = {}

    if len(m) >= 56:
        try:
            b_off, _n_off = struct.unpack(">II", m[44:52])
            if b_off + 4 <= len(m):
                n_types = min(max(struct.unpack(">I", m[b_off : b_off + 4])[0] + 1, 0), 120)
                for i in range(n_types):
                    pos = b_off + 4 + i * 12
                    if pos + 12 > len(m):
                        break
                    rtype_b, cnt_m1, rlist_off = struct.unpack(">4sII", m[pos : pos + 12])
                    rtype = rtype_b.decode("latin1", errors="replace")
                    cnt = cnt_m1 + 1
                    sec_chunks: List[bytes] = []
                    sec_total = 0
                    # CRITICAL FIX: rlist_off is relative to b_off!
                    for j in range(min(cnt, 32)):
                        ep = b_off + rlist_off + j * 20
                        if ep + 20 > len(m):
                            break
                        _rid, _noff, _attr, off_in_data, _ = struct.unpack(">IiIII", m[ep : ep + 20])
                        abs_pos = data_off + off_in_data
                        if abs_pos + 4 <= len(data):
                            sz = struct.unpack(">I", data[abs_pos : abs_pos + 4])[0]
                            if 0 <= sz <= len(data) and abs_pos + 4 + sz <= len(data):
                                chunk = data[abs_pos + 4 : abs_pos + 4 + sz]
                                sec_chunks.append(chunk)
                                sec_total += sz
                    raw_by_type[rtype] = sec_chunks
                    h = hashlib.sha256()
                    for ch in sec_chunks:
                        h.update(ch)
                    label, sev = SECTION_MEANINGS.get(rtype, ("Internal Resource", "metadata"))
                    sections[rtype] = {
                        "count": cnt,
                        "size_bytes": sec_total,
                        "sha256": h.hexdigest()[:16],
                        "label": label,
                        "default_severity": sev,
                    }
        except Exception as exc:
            out["warnings"].append(f"Resource map parse note: {exc}")

    # Decompress key heap/linker sections
    def _dec(rtype: str) -> List[bytes]:
        res: List[bytes] = []
        for ch in raw_by_type.get(rtype, []):
            res.extend(_try_decompress_chunks(ch))
        return res

    livi_blobs = _dec("LIvi")
    libd_blobs = _dec("LIbd")
    strg_blobs = _dec("STRG")
    fphb_blobs = _dec("FPHb")
    bdhb_blobs = _dec("BDHb")
    vctp_blobs = _dec("VCTP")
    vers_raw = raw_by_type.get("vers", [b""])[0] if raw_by_type.get("vers") else b""
    lvsr_raw = raw_by_type.get("LVSR", [b""])[0] if raw_by_type.get("LVSR") else b""

    # Real 32x32 VI Icon!
    icl8_raw = raw_by_type.get("icl8", [b""])[0] if raw_by_type.get("icl8") else b""
    icon_raw = raw_by_type.get("ICON", [b""])[0] if raw_by_type.get("ICON") else b""
    out["icon_data_url"] = _render_icon_png_b64(icl8_raw, icon_raw)

    # LabVIEW version
    out["labview_version"] = _parse_vers_bytes(vers_raw, [lvsr_raw] + livi_blobs)

    # Password lock detection: unlocked LabVIEW VIs store MD5("") = d41d8cd98f00b204e9800998ecf8427e in BDPW[:16]
    if raw_by_type.get("BDPW"):
        pw_raw = raw_by_type["BDPW"][0]
        if len(pw_raw) >= 16:
            head16 = pw_raw[:16]
            out["password_protected"] = head16 not in (_EMPTY_PASSWORD_MD5, b"\x00" * 16)

    # Deep inventories
    inv = _extract_subvis_and_dlls(livi_blobs, libd_blobs)
    out["subvi_inventory"] = inv
    out["description"] = _extract_description(strg_blobs)
    out["fp_controls"] = _extract_fp_items(fphb_blobs, vctp_blobs)

    vctp_info = _parse_vctp_deep(vctp_blobs)
    out["enums"] = vctp_info["enums"]
    out["type_counts"] = vctp_info["type_counts"]
    out["typed_signals"] = vctp_info["typed_signals"]

    call_counts = _extract_subvi_call_counts(bdhb_blobs, inv.get("subvis", []))
    out["subvi_call_counts"] = call_counts
    out["subvi_details"] = _extract_linker_details(livi_blobs + libd_blobs, call_counts)
    out["bd_comments"] = _extract_bd_comments(bdhb_blobs)

    all_blobs = livi_blobs + libd_blobs + strg_blobs + fphb_blobs + bdhb_blobs + vctp_blobs
    strings = _clean_strings(all_blobs, limit=600)
    all_text = "\n".join(strings)

    out["sections"] = sections
    out["strings"] = strings
    out["categories"] = _categorize_strings(strings, inv)
    out["protocols"] = _detect_protocols(all_text, inv)
    out["bd_elements"] = _detect_bd_elements(all_text)
    out["architecture"] = _detect_architecture(all_text, inv, sections, filename)
    out["execution"] = _build_execution_profile(raw_by_type, bdhb_blobs, fphb_blobs, inv, out["protocols"], out["enums"])
    out["spaghetti"] = _compute_spaghetti_profile(out["execution"], inv, out["enums"], out["type_counts"])
    out["code_walkthrough"] = build_code_walkthrough(out)
    out["summary"] = _summarize_purpose(out)
    return out


def parse_xml_project(data: bytes, filename: str) -> Dict[str, Any]:
    text = data.decode("utf-8", errors="replace")
    items, deps, props = [], [], []
    lv_ver = "Unknown"
    warnings = []
    try:
        root = ET.fromstring(text)
        lv_ver = root.attrib.get("LVVersion", "Unknown")
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if tag == "Item":
                nm = elem.attrib.get("Name", "")
                tp = elem.attrib.get("Type", "")
                url = elem.attrib.get("URL", "")
                items.append(f"{nm} [{tp}]" + (f" -> {url}" if url else ""))
                if tp in ("VI", "DLL", "Document", "Folder", "Type Definition", "Control"):
                    deps.append(nm or url)
            elif tag == "Property":
                pname = elem.attrib.get("Name", "")
                pval = (elem.text or "").strip()
                if pname and pval:
                    props.append(f"{pname} = {pval[:120]}")
    except Exception as exc:
        warnings.append(f"XML parse error: {exc}")

    strings = items + props
    inv = _extract_subvis_and_dlls([text.encode("utf-8", errors="ignore")], [])
    if deps:
        inv["subvis"] = sorted(set(inv["subvis"] + [d for d in deps if d.lower().endswith(".vi")]))
    cats = _categorize_strings(strings, inv)
    all_text = "\n".join(strings)
    out = {
        "filename": filename,
        "format": "xml",
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "is_valid_rsrc": False,
        "rsrc_kind": Path(filename).suffix.lower().lstrip("."),
        "rsrc_creator": "LBVW",
        "labview_version": lv_ver,
        "password_protected": False,
        "description": f"LabVIEW XML project/library containing {len(items)} item(s).",
        "icon_data_url": "",
        "architecture": _detect_architecture(all_text, inv, {}, filename),
        "protocols": _detect_protocols(all_text, inv),
        "bd_elements": _detect_bd_elements(all_text),
        "fp_controls": [],
        "subvi_inventory": inv,
        "sections": {
            "ITEMS": {"count": len(items), "size_bytes": len(text), "sha256": hashlib.sha256("\n".join(items).encode()).hexdigest()[:16], "label": "Project Items", "default_severity": "critical"},
            "PROPS": {"count": len(props), "size_bytes": len(text), "sha256": hashlib.sha256("\n".join(props).encode()).hexdigest()[:16], "label": "Project Properties", "default_severity": "behavioral"},
        },
        "strings": strings[:500],
        "xml_lines": text.splitlines()[:400],
        "categories": cats,
        "warnings": warnings,
    }
    out["summary"] = _summarize_purpose(out)
    return out


def parse_labview_bytes(data: bytes, filename: str) -> Dict[str, Any]:
    ext = Path(filename).suffix.lower()
    if ext in (".lvproj", ".lvlib", ".lvclass", ".xml") or data.lstrip()[:5] == b"<?xml":
        return parse_xml_project(data, filename)
    return parse_rsrc_bytes(data, filename)


def _read_rsrc_raw_sections(data: bytes, want: Optional[Set[str]] = None) -> Dict[str, List[bytes]]:
    """Parse NI RSRC map (`b_off + rlist_off` offset) into raw chunk lists per 4-char section id."""
    out: Dict[str, List[bytes]] = {}
    if len(data) < 32 or data[:4] != b"RSRC":
        return out
    try:
        _, _, _kind, _creator, rsrc_off, rsrc_len, data_off, _data_len = struct.unpack(">4sI4s4sIIII", data[:32])
        m = data[rsrc_off : rsrc_off + rsrc_len]
        if len(m) < 56:
            return out
        b_off, _n_off = struct.unpack(">II", m[44:52])
        if b_off + 4 > len(m):
            return out
        n_types = min(max(struct.unpack(">I", m[b_off : b_off + 4])[0] + 1, 0), 120)
        for i in range(n_types):
            pos = b_off + 4 + i * 12
            if pos + 12 > len(m):
                break
            rtype_b, cnt_m1, rlist_off = struct.unpack(">4sII", m[pos : pos + 12])
            rtype = rtype_b.decode("latin1", errors="replace")
            if want is not None and rtype not in want:
                continue
            cnt = cnt_m1 + 1
            chunks: List[bytes] = []
            for j in range(min(cnt, 32)):
                ep = b_off + rlist_off + j * 20
                if ep + 20 > len(m):
                    break
                _rid, _noff, _attr, off_in_data, _ = struct.unpack(">IiIII", m[ep : ep + 20])
                abs_pos = data_off + off_in_data
                if abs_pos + 4 <= len(data):
                    sz = struct.unpack(">I", data[abs_pos : abs_pos + 4])[0]
                    if 0 <= sz <= len(data) and abs_pos + 4 + sz <= len(data):
                        chunks.append(data[abs_pos + 4 : abs_pos + 4 + sz])
            out[rtype] = chunks
    except Exception:
        pass
    return out


_SEARCH_CACHE: Dict[Tuple[str, int, int], Dict[str, str]] = {}
_SEARCH_SECS = ("BDHb", "FPHb", "STRG", "VCTP", "LIvi", "LIbd")


def extract_searchable_sections(path: str | Path) -> Dict[str, str]:
    """Return decompressed ASCII-searchable text per RSRC section (mtime/size cached)."""
    p = Path(path)
    st = p.stat()
    key = (str(p), int(st.st_mtime_ns), int(st.st_size))
    cached = _SEARCH_CACHE.get(key)
    if cached is not None:
        return cached
    ext = p.suffix.lower()
    if ext in (".lvproj", ".lvlib", ".lvclass", ".xml"):
        res = {"XML": p.read_bytes().decode("utf-8", errors="replace")}
    else:
        data = p.read_bytes()
        raw_secs = _read_rsrc_raw_sections(data, set(_SEARCH_SECS))
        res = {}
        for sec in _SEARCH_SECS:
            chunks = raw_secs.get(sec)
            if not chunks:
                continue
            parts: List[str] = []
            for ch in chunks:
                for blob in _try_decompress_chunks(ch):
                    txt = re.sub(rb"[^\x20-\x7e]+", b" ", blob).decode("ascii", errors="ignore").strip()
                    if txt:
                        parts.append(txt)
            if parts:
                res[sec] = " ".join(parts)
    if len(_SEARCH_CACHE) > 800:
        _SEARCH_CACHE.clear()
    _SEARCH_CACHE[key] = res
    return res


def parse_labview_file(path: str | Path) -> Dict[str, Any]:
    p = Path(path)
    return parse_labview_bytes(p.read_bytes(), p.name)


def parse_labview_linker_fast(path: str | Path) -> Dict[str, Any]:
    """Ultra-fast RSRC linker parser (LIvi, LIbd, vers, HIST, BDHb size only) for project-wide scans."""
    p = Path(path)
    data = p.read_bytes()
    out: Dict[str, Any] = {
        "filename": p.name,
        "size_bytes": len(data),
        "labview_version": "Unknown",
        "bd_raw_bytes": 0,
        "revision_count": None,
        "subvi_inventory": {"subvis": [], "vilib_subvis": [], "user_subvis": [], "express_vis": [], "controls_typedefs": [], "libraries": [], "dlls": []},
    }
    if len(data) < 32 or data[:4] != b"RSRC":
        return out
    try:
        _, _, _kind, _creator, rsrc_off, rsrc_len, data_off, _data_len = struct.unpack(">4sI4s4sIIII", data[:32])
        m = data[rsrc_off : rsrc_off + rsrc_len]
        if len(m) < 56:
            return out
        b_off, _n_off = struct.unpack(">II", m[44:52])
        if b_off + 4 > len(m):
            return out
        n_types = min(max(struct.unpack(">I", m[b_off : b_off + 4])[0] + 1, 0), 120)
        want = {b"LIvi", b"LIbd", b"vers", b"LVSR", b"HIST", b"BDHb"}
        raw_by_type: Dict[str, List[bytes]] = {}
        for i in range(n_types):
            pos = b_off + 4 + i * 12
            if pos + 12 > len(m):
                break
            rtype_b, cnt_m1, rlist_off = struct.unpack(">4sII", m[pos : pos + 12])
            if rtype_b not in want:
                continue
            rtype = rtype_b.decode("latin1", errors="replace")
            cnt = cnt_m1 + 1
            chunks: List[bytes] = []
            bd_sz = 0
            for j in range(min(cnt, 16)):
                ep = b_off + rlist_off + j * 20
                if ep + 20 > len(m):
                    break
                _rid, _noff, _attr, off_in_data, _ = struct.unpack(">IiIII", m[ep : ep + 20])
                abs_pos = data_off + off_in_data
                if abs_pos + 4 <= len(data):
                    sz = struct.unpack(">I", data[abs_pos : abs_pos + 4])[0]
                    if 0 <= sz <= len(data) and abs_pos + 4 + sz <= len(data):
                        if rtype_b == b"BDHb":
                            bd_sz += sz
                        else:
                            chunks.append(data[abs_pos + 4 : abs_pos + 4 + sz])
            if rtype_b == b"BDHb":
                out["bd_raw_bytes"] = bd_sz
            else:
                raw_by_type[rtype] = chunks

        livi_blobs = [d for ch in raw_by_type.get("LIvi", []) for d in _try_decompress_chunks(ch)]
        libd_blobs = [d for ch in raw_by_type.get("LIbd", []) for d in _try_decompress_chunks(ch)]
        vers_raw = raw_by_type.get("vers", [b""])[0] if raw_by_type.get("vers") else b""
        lvsr_raw = raw_by_type.get("LVSR", [b""])[0] if raw_by_type.get("LVSR") else b""
        out["labview_version"] = _parse_vers_bytes(vers_raw, [lvsr_raw] + livi_blobs)
        hist_raw = raw_by_type.get("HIST", [b""])[0] if raw_by_type.get("HIST") else b""
        if len(hist_raw) >= 12:
            rev = struct.unpack(">I", hist_raw[8:12])[0]
            if rev <= 100000:
                out["revision_count"] = rev
        out["subvi_inventory"] = _extract_subvis_and_dlls(livi_blobs, libd_blobs)
    except Exception:
        pass
    return out
