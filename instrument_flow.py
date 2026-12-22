"""Instrument Protocol Explanation, Device Detection & Offline Flowcharts (LabVIEW Diff Studio v7)."""

from __future__ import annotations

import html
import re
from typing import Any, Dict, List, Set, Tuple

PROTOCOL_KB: Dict[str, Dict[str, Any]] = {
    "VISA / Serial (RS-232 / RS-485)": {
        "short": "VISA/Serial",
        "what": (
            "NI-VISA abstracts serial (RS-232, RS-485, USB-CDC/virtual COM) communication behind a uniform "
            "session handle. LabVIEW configures baud rate, data bits, parity, stop bits, and termination "
            "character once, then exchanges ASCII or binary command/response frames."
        ),
        "physical_layer": "RS-232 / RS-485 / USB-to-Serial (COM / ASRL::INSTR)",
        "labview_apis": [
            "VISA Configure Serial Port", "VISA Open", "VISA Set I/O Buffer Size",
            "VISA Write", "VISA Read", "VISA Flush I/O Buffer", "VISA Close",
        ],
        "typical_sequence": ["Open / Configure Port (baud, parity, term char)", "Flush stale RX buffer", "Write command frame", "Wait / Read response bytes", "Parse payload & verify checksum", "Close VISA session"],
        "keywords": r"visa|asrl\d+|com\d+|serial|rs-?232|rs-?485|baud|parity|stop bit|term char|arduino|uno|due",
        "debug_tips": [
            "Match baud rate, parity (N/E/O), stop bits, and flow control with the instrument manual.",
            "Enable the correct termination character (typically LF `0x0A` or CR `0x0D`) or use `Bytes at Port` with timeout.",
            "Always pair `VISA Open` / `Configure` with `VISA Close` outside the loop so the COM port is not left locked.",
            "Verify no serial terminal (PuTTY / NI MAX) holds the same COM port exclusively.",
        ],
    },
    "SCPI / GPIB / Instrument Control": {
        "short": "SCPI/GPIB",
        "what": (
            "SCPI (Standard Commands for Programmable Instruments) is a human-readable ASCII command language "
            "sent over GPIB (IEEE-488.2), USBTMC, LAN VXI-11/Socket, or Serial. Commands follow colon-separated "
            "trees like `SOUR:VOLT 24.0` and queries end with `?` (e.g. `*IDN?`, `MEAS:CURR?`)."
        ),
        "physical_layer": "GPIB (IEEE-488.2) / USBTMC / LAN VXI-11 / Raw TCP Socket",
        "labview_apis": ["VISA Open", "VISA Write", "VISA Read", "GPIB Write / Read", "Property Node (Timeout)"],
        "typical_sequence": ["Open VISA/GPIB session", "Query `*IDN?` to confirm identity", "Send `*RST` / configure range & limits", "Enable output (`OUTP ON`)", "Query measurements (`MEAS:*?`)", "Safe shutdown (`OUTP OFF`) & close"],
        "keywords": r"scpi|gpib|\*idn|\*rst|sour:|meas:|sens:|conf:|outp|volt|curr|ieee.?488",
        "debug_tips": [
            "Check `SYST:ERR?` after every configuration sequence to catch silent syntax or range errors.",
            "Append `\\n` (LF) to every command and confirm the instrument's EOI / EOS setting.",
            "Set a realistic VISA timeout (e.g. 2000–5000 ms) before slow auto-ranging `MEAS:` queries.",
            "Send `OUTP OFF` in both normal exit AND error shutdown paths for power supplies.",
        ],
    },
    "Modbus TCP / RTU": {
        "short": "Modbus",
        "what": (
            "Modbus is an industrial master/client–slave/server register protocol widely used with PLCs, "
            "temperature controllers, energy meters, and Yokogawa DAQ units. Coils (0x) and discrete inputs (1x) "
            "are single bits; input registers (3x) and holding registers (4x) are 16-bit words."
        ),
        "physical_layer": "Ethernet TCP Port 502 (Modbus TCP) or RS-485 (Modbus RTU)",
        "labview_apis": ["NI Modbus Create Master Instance", "Read Holding Registers", "Write Single/Multiple Registers", "Read/Write Coils", "Shutdown / Close Master"],
        "typical_sequence": ["Connect to IP:502 (or RTU COM + Slave ID)", "Set unit/slave ID & timeout", "Read input/holding registers or coils", "Scale raw U16/I16/Float words (endianness)", "Write setpoint/coil commands", "Close Modbus master session"],
        "keywords": r"modbus|coil|holding|input reg|slave|502|30001|40001|register|plc",
        "debug_tips": [
            "Double-check 0-based vs 1-based addressing (register `40001` in manuals is often offset `0` in LabVIEW).",
            "Verify word/byte swap order (Big-Endian vs Little-Endian) when decoding 32-bit Floats across two 16-bit registers.",
            "Ensure Windows Firewall allows outbound TCP port `502` and the Slave/Unit ID matches.",
            "Use a retry/reconnect state when polling over plant LAN so transient timeouts do not halt a test.",
        ],
    },
    "TCP / UDP / Ethernet": {
        "short": "TCP/UDP",
        "what": (
            "Raw TCP/IP provides a reliable, ordered byte stream to a target IP address and port, while UDP "
            "sends lightweight connectionless datagrams. LabVIEW opens a connection refnum, writes framed bytes "
            "(length-prefixed or delimited), reads responses with a timeout, and closes the socket."
        ),
        "physical_layer": "Ethernet / Wi-Fi (IPv4 / IPv6 Socket)",
        "labview_apis": ["TCP Open Connection", "TCP Write", "TCP Read", "UDP Open / Read / Write", "TCP Close Connection"],
        "typical_sequence": ["Open TCP socket (IP, port, timeout)", "Send command/frame", "Read bytes (Standard / CRLF / Buffered)", "Parse message frame", "Close TCP socket on exit/error"],
        "keywords": r"tcpip|tcp open|tcp read|tcp write|tcp close|udp|socket|192\.168|127\.0\.0\.1|connect timeout|address",
        "debug_tips": [
            "Use `CRLF` or length-prefixed framing in `TCP Read` — TCP is a stream and can split one packet across two reads.",
            "Verify IP subnet, static IP configuration, and firewall rules on the bench PC.",
            "Handle error `66` (peer closed connection) and error `56` (timeout) gracefully with reconnect logic.",
        ],
    },
    "NI-DAQmx / Hardware I/O": {
        "short": "NI-DAQmx",
        "what": (
            "NI-DAQmx is National Instruments' hardware driver for analog/digital I/O, counters, and CompactDAQ/"
            "PXI/PCI DAQ cards. Applications create virtual channels inside a Task, configure sample timing, "
            "start acquisition, read/write waveforms or samples in a loop, and clear the Task."
        ),
        "physical_layer": "NI CompactDAQ / PXI / PCIe / USB-DAQ (`Dev1/ai0`)",
        "labview_apis": ["DAQmx Create Virtual Channel", "DAQmx Timing", "DAQmx Start Task", "DAQmx Read / Write", "DAQmx Stop / Clear Task"],
        "typical_sequence": ["Create Task & Virtual Channels", "Configure sample clock / rate", "Start Task", "Loop: Read/Write samples", "Stop & Clear Task"],
        "keywords": r"daqmx|cdaq|pxi|compactrio|crio|fpga|dev\d+/|clear task|start task|sample clock",
        "debug_tips": [
            "Always call `DAQmx Clear Task` outside the loop (even if an error occurred) to avoid error `-50103` (resource reserved).",
            "Confirm device names (`Dev1`, `cDAQ1Mod1`) match NI MAX after moving code to another bench.",
            "Match buffer size and loop read count so hardware FIFO does not overflow (`-200279`).",
        ],
    },
    "CAN / CANopen / NI-XNET / LIN": {
        "short": "CAN/XNET",
        "what": (
            "Controller Area Network (CAN/CANopen/LIN) is a deterministic differential serial bus used in "
            "automotive and industrial rigs. NI-XNET maps raw frame IDs and bitfields via a DBC/FIBEX database "
            "to scaled engineering signals."
        ),
        "physical_layer": "CAN High/Low (twisted pair, 120 Ω termination) / LIN",
        "labview_apis": ["XNET Create Session", "XNET Read", "XNET Write", "XNET Clear"],
        "typical_sequence": ["Load DBC database & create XNET session", "Configure baud rate", "Start session", "Read/Write frames or signals", "Clear session"],
        "keywords": r"xnet|canopen|can frame|ni-can|lin bus|\bdbc\b",
        "debug_tips": [
            "Verify 120 Ω termination resistors at both ends of the CAN bus and exact baud rate (e.g. 500 kbps).",
            "Check interface alias (`CAN1`) matches NI MAX.",
            "Confirm CAN frame endianness and bit-start in the DBC file.",
        ],
    },
    "HTTP / REST / WebSocket / MQTT": {
        "short": "HTTP/MQTT",
        "what": (
            "Web/IoT protocols let LabVIEW VIs push telemetry, pull calibration configs, or talk to cloud/"
            "local microservices over HTTP REST endpoints, persistent WebSockets, or MQTT pub/sub brokers."
        ),
        "physical_layer": "TCP/IP (HTTP 80 / HTTPS 443 / MQTT 1883)",
        "labview_apis": ["NI HTTP Client Open Handle", "HTTP GET / POST", "Close Handle", "Flatten/Unflatten JSON"],
        "typical_sequence": ["Open HTTP/MQTT client handle", "Set headers / auth token", "Send GET/POST or Publish/Subscribe", "Parse JSON response & HTTP status code", "Close handle"],
        "keywords": r"https?://|http client|open handle|websocket|mqtt|rest api|json",
        "debug_tips": [
            "Check HTTP status codes (200/401/404/500) before parsing JSON bodies.",
            "Set request timeouts so an unreachable server cannot freeze the UI loop.",
            "Keep TLS certificates updated on Windows bench PCs when calling HTTPS APIs.",
        ],
    },
    "TDMS / CSV / Excel Logging": {
        "short": "Logging",
        "what": (
            "Structured test-data logging persists measurements and metadata to NI TDMS (fast binary, "
            "channel/group properties), delimited CSV text files, or Excel workbooks for post-test reporting."
        ),
        "physical_layer": "Local Disk / Network Share (`.tdms`, `.csv`, `.xlsx`)",
        "labview_apis": ["TDMS Open", "TDMS Write", "TDMS Close", "Write Delimited Spreadsheet", "Open/Create/Replace File"],
        "typical_sequence": ["Build timestamped file path", "Open/Create file & write header/properties", "Append samples inside loop (buffered)", "Flush & Close file cleanly"],
        "keywords": r"tdms|\.csv|excel|report generation|write delimited|save|log file|open/create|close file",
        "debug_tips": [
            "Open the file once before the loop and close after — opening/closing per sample destroys throughput.",
            "Always close TDMS files cleanly or flush periodically so power loss doesn't truncate the `.tdms_index`.",
            "Avoid hardcoded `D:\\` paths; derive log folders from a config file or user selection.",
        ],
    },
    "SQL / Database": {
        "short": "SQL/DB",
        "what": (
            "Database connectivity stores test recipes, calibration limits, serial numbers, and pass/fail "
            "results in relational tables (SQLite, MySQL, PostgreSQL, or ODBC/Access)."
        ),
        "physical_layer": "Local DB file (`.sqlite`) or TCP/ODBC connection",
        "labview_apis": ["DB Tools Open Connection", "DB Tools Execute Query", "DB Tools Fetch All Data", "DB Tools Close Connection"],
        "typical_sequence": ["Open DB connection / DSN", "Prepare parameterized query", "Execute INSERT/SELECT", "Fetch & convert Variant data", "Close connection"],
        "keywords": r"sqlite|mysql|postgres|\bsql\b|odbc|database",
        "debug_tips": [
            "Use parameterized queries to avoid syntax crashes from special characters in DUT serial numbers.",
            "Close connections on error and guard writes with transactions for batch speed.",
        ],
    },
    "ActiveX / .NET / Native DLL": {
        "short": ".NET/DLL",
        "what": (
            "External code integration calls Windows Win32 DLLs (`Call Library Function Node`), `.NET` "
            "assemblies, or ActiveX/COM servers (e.g., vendor SDKs, camera drivers, Excel, `kernel32.dll`)."
        ),
        "physical_layer": "In-Process Native Library / Windows COM / CLR",
        "labview_apis": ["Call Library Function Node", ".NET Constructor / Invoke Node", "Automation Open / Close"],
        "typical_sequence": ["Load DLL / construct .NET or COM object", "Invoke driver methods & pass buffers", "Check return code / marshal errors", "Close / Dispose external reference"],
        "keywords": r"\.dll|activex|dotnet|\.net|constructor node|call library|kernel32",
        "debug_tips": [
            "Match DLL bitness (32-bit vs 64-bit) with LabVIEW bitness.",
            "Use 'Run in UI thread' unless the vendor confirms the DLL is fully thread-safe.",
            "Pre-allocate output string/array buffers before passing pointers into C DLLs.",
            "Dispose `.NET`/ActiveX references explicitly (`Close Reference`) to prevent memory leaks.",
        ],
    },
    "LabVIEW Property / Invoke API": {
        "short": "VI Server",
        "what": (
            "LabVIEW's VI Server (`Property Node` / `Invoke Node`) programmatically controls front-panel "
            "elements, window state, dynamic VI execution, and application properties."
        ),
        "physical_layer": "In-Process LabVIEW Runtime / VI Server TCP",
        "labview_apis": ["Property Node", "Invoke Node", "Open VI Reference", "Close Reference"],
        "typical_sequence": ["Obtain VI/Control reference", "Read/Write properties or invoke methods", "Check error cluster", "Close dynamically opened references"],
        "keywords": r"property node|invoke node|vi server|application:|command line arguments",
        "debug_tips": [
            "Property Nodes force UI-thread switches — keep them out of high-speed acquisition loops.",
            "Always close references obtained via `Open VI Reference` or `Controls[]`.",
        ],
    },
}

INSTRUMENT_HINTS: List[Tuple[str, str]] = [
    ("Humidity / Temperature Sensor", r"\b(humidity|temp(?:erature)?|thermocouple|rtd|pt100|hygro)\b"),
    ("Camera / Vision System", r"\b(camera|live feed|imaq|vision|frame grab|opencv|microscope)\b"),
    ("Arduino UNO / DUE Controller", r"\b(arduino|uno path|due path|due\b|uno\b)\b"),
    ("PLC / Safety Interlock Controller", r"\b(plc|e-?stop|interlock|coil|modbus)\b"),
    ("Programmable Power Supply", r"\b(power supply|volt(?:age)? setpoint|outp on|current limit|smu)\b"),
    ("Multimeter / DMM", r"\b(dmm|multimeter|meas:volt|meas:curr|meas:res)\b"),
    ("Load Cell / Force / Friction Sensor", r"\b(load cell|friction|force|torque|newton|cof\b)\b"),
    ("Motor / Servo / Actuator", r"\b(motor|servo|stepper|actuator|rpm|stroke|speed)\b"),
    ("Heater / Oven / PID Controller", r"\b(heater|oven|pid|ramp|soak|setpoint)\b"),
    ("Chiller / Cooling Unit", r"\b(chiller|cooling|coolant)\b"),
    ("Oscilloscope / Waveform Digitizer", r"\b(oscilloscope|scope|digitizer|trigger)\b"),
    ("Flow Meter / Pump", r"\b(flow meter|flow rate|pump|lpm)\b"),
    ("Pressure Sensor / Transducer", r"\b(pressure|bar\b|psi\b|pascal|vacuum)\b"),
]

STEP_PATTERNS: List[Tuple[str, str]] = [
    ("Open / Connect", r"open|connect|init|obtain|create"),
    ("Configure", r"config|baud|parity|timeout|property node|timing|rate|range"),
    ("Write / Command", r"write|send|command|outp|sour:|\*rst|set "),
    ("Read / Query", r"read|query|meas|fetch|receive|acquire|grab|poll"),
    ("Parse / Process", r"parse|scan from string|spreadsheet string|convert|fit|scale|fft|rms|filter"),
    ("Log / Display", r"log|tdms|csv|chart|graph|save|export|report|excel"),
    ("Close / Release", r"close|release|disconnect|stop|exit|clear task|shutdown|dispose"),
    ("Error Handling", r"error|fault|retry|timeout|abort|interlock|estop"),
]

_COMM_VERB_RE = re.compile(r"\b(init|open|connect|config|read|write|send|query|start|stop|close|disconnect|error|fault|camera)\b", re.I)
_IPV4_PORT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b|\bport\s*\(?\s*\d{2,5}\s*\)?", re.I)
_URL_RE = re.compile(r"https?://[^\s\"'<>]{4,80}", re.I)
_DAQ_CHAN_RE = re.compile(r"\bDev\d+/(?:ai|ao|di|do|ctr)\d+(?::\d+)?\b", re.I)


def _san_mermaid(text: str, max_len: int = 44) -> str:
    s = re.sub(r'[#;:"\[\]{}()<>|]+', " ", str(text or ""))
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


def _esc(text: str, max_len: int = 44) -> str:
    s = str(text or "").strip()
    if len(s) > max_len:
        s = s[: max_len - 1] + "…"
    return html.escape(s)


def build_instrument_profile(vi: Dict[str, Any]) -> Dict[str, Any]:
    """Build rich protocol explanations, extracted resources, ordered steps & detected devices."""
    cats = vi.get("categories") or {}
    inv = vi.get("subvi_inventory") or {}
    subvis = list(inv.get("subvis") or [])
    dlls = list(inv.get("dlls") or [])
    strings = list(vi.get("strings") or [])
    bd_cmts = list(vi.get("bd_comments") or [])
    fp_ctrls = list(vi.get("fp_controls") or [])
    enums = list(vi.get("enums") or [])

    enum_vals = [str(v) for e in enums for v in (e.get("values") or [])]
    all_lines = strings + bd_cmts + subvis + fp_ctrls
    all_blob = "\n".join(all_lines + enum_vals)

    protocols_out: List[Dict[str, Any]] = []
    for p in (vi.get("protocols") or []):
        pname = p.get("protocol") or p.get("name") or ""
        kb = PROTOCOL_KB.get(pname) or {
            "short": pname[:12],
            "what": f"Detected communication/API usage matching: {p.get('evidence', '')}.",
            "physical_layer": "Software / Hardware Bus",
            "labview_apis": [],
            "typical_sequence": [],
            "keywords": re.escape(pname.split()[0]) if pname else ".*",
            "debug_tips": ["Verify timeouts, resource cleanup, and error cluster propagation."],
        }
        kw_re = re.compile(kb["keywords"], re.I)
        related_subvis = [sv for sv in subvis if kw_re.search(sv)][:12]

        # Collect protocol-specific concrete resources
        resources: List[str] = []
        low_name = pname.lower()
        if "visa" in low_name or "serial" in low_name:
            resources.extend(cats.get("visa_resources") or [])
            resources.extend(s[:60] for s in strings if re.search(r"\b(?:COM\d{1,3}|ASRL\d+|baud|parity)\b", s, re.I))
        elif "modbus" in low_name:
            resources.extend(cats.get("modbus_refs") or [])
            resources.extend(m.group(0) for m in _IPV4_PORT_RE.finditer(all_blob))
            resources.extend(s[:60] for s in strings if re.search(r"slave|holding|input reg|port\s*\(?502", s, re.I))
        elif "scpi" in low_name or "gpib" in low_name:
            resources.extend(cats.get("scpi_commands") or [])
            resources.extend(v for v in (cats.get("visa_resources") or []) if "gpib" in v.lower())
        elif "tcp" in low_name or "udp" in low_name:
            resources.extend(cats.get("visa_resources") or [])
            resources.extend(m.group(0) for m in _IPV4_PORT_RE.finditer(all_blob))
        elif "daqmx" in low_name:
            resources.extend(m.group(0) for m in _DAQ_CHAN_RE.finditer(all_blob))
        elif "dll" in low_name or "activex" in low_name:
            resources.extend(dlls)
        elif "http" in low_name or "mqtt" in low_name:
            resources.extend(m.group(0) for m in _URL_RE.finditer(all_blob))
        elif "tdms" in low_name or "csv" in low_name or "logging" in low_name:
            resources.extend(cats.get("file_paths") or [])
        # Dedupe preserving order
        seen_r: Set[str] = set()
        clean_res: List[str] = []
        for r in resources:
            rr = str(r).strip()
            if rr and rr.lower() not in seen_r:
                seen_r.add(rr.lower())
                clean_res.append(rr)
                if len(clean_res) >= 14:
                    break

        # Build ordered evidence steps filtered by KB keywords
        ev_lines = [ln for ln in (strings + bd_cmts + related_subvis) if kw_re.search(ln)]
        if not ev_lines:
            ev_lines = [p.get("evidence", "")] if p.get("evidence") else []
        steps: List[Dict[str, Any]] = []
        for step_name, sp_pat in STEP_PATTERNS:
            sre = re.compile(sp_pat, re.I)
            hits: List[str] = []
            seen_h: Set[str] = set()
            for ln in ev_lines:
                if sre.search(ln):
                    snippet = ln.strip()[:90]
                    if snippet.lower() not in seen_h:
                        seen_h.add(snippet.lower())
                        hits.append(snippet)
                        if len(hits) >= 3:
                            break
            if hits:
                steps.append({"step": step_name, "evidence": hits})

        protocols_out.append({
            "name": pname,
            "short": kb.get("short", pname[:12]),
            "evidence": p.get("evidence", ""),
            "explanation": kb["what"],
            "physical_layer": kb["physical_layer"],
            "labview_apis": kb["labview_apis"],
            "typical_sequence": kb["typical_sequence"],
            "debug_tips": kb["debug_tips"],
            "resources": clean_res,
            "related_subvis": related_subvis,
            "steps": steps,
        })

    # Communication state machines decoded from VCTP Enums
    comm_sms: List[Dict[str, Any]] = []
    seen_sm: Set[Tuple[str, Tuple[str, ...]]] = set()
    for e in enums:
        vals = [str(v) for v in (e.get("values") or [])]
        verb_hits = sum(1 for v in vals if _COMM_VERB_RE.search(v))
        if verb_hits >= 3:
            key = (e.get("name", "Enum"), tuple(vals))
            if key not in seen_sm:
                seen_sm.add(key)
                comm_sms.append({
                    "name": e.get("name", "Enum"),
                    "states": vals,
                    "source": "exact state order decoded from VCTP Enum",
                })

    # Detected instruments / hardware devices
    instruments: List[Dict[str, Any]] = []
    for dev_name, dev_pat in INSTRUMENT_HINTS:
        dre = re.compile(dev_pat, re.I)
        ev: List[str] = []
        seen_e: Set[str] = set()
        for src in (fp_ctrls + subvis + enum_vals + strings[:200]):
            if dre.search(src):
                clean = src.strip()[:60]
                if clean.lower() not in seen_e:
                    seen_e.add(clean.lower())
                    ev.append(clean)
                    if len(ev) >= 4:
                        break
        if ev:
            instruments.append({"device": dev_name, "evidence": ev})

    return {
        "protocols": protocols_out,
        "comm_state_machines": comm_sms[:6],
        "instruments": instruments,
    }


def _svg_box(x: float, y: float, w: float, h: float, title: str, lines: List[str], fill: str, stroke: str, badge: str = "") -> str:
    parts = [
        f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>',
        f'<text x="{x + 12:.1f}" y="{y + 20:.1f}" fill="#f1f5f9" font-size="11.5" font-weight="700" font-family="Segoe UI,system-ui,sans-serif">{_esc(title, 34)}</text>',
    ]
    if badge:
        bw = max(34, len(badge) * 5.8 + 10)
        bx = x + w - bw - 8
        parts.append(
            f'<rect x="{bx:.1f}" y="{y + 7:.1f}" width="{bw:.1f}" height="16" rx="8" fill="{stroke}" fill-opacity="0.22" stroke="{stroke}" stroke-width="0.8"/>'
            f'<text x="{bx + bw / 2:.1f}" y="{y + 18:.1f}" fill="#e2e8f0" font-size="8.8" font-weight="700" text-anchor="middle" font-family="Segoe UI,sans-serif">{_esc(badge, 14)}</text>'
        )
    ly = y + 36
    for ln in lines[:6]:
        parts.append(
            f'<text x="{x + 12:.1f}" y="{ly:.1f}" fill="#cbd5e1" font-size="9.8" font-family="Consolas,Segoe UI,monospace">{_esc(ln, 38)}</text>'
        )
        ly += 14
    return "\n".join(parts)


def build_instrument_flow_svg(profile: Dict[str, Any], title: str = "Instrument Communication Flow") -> str:
    """Offline inline SVG showing Operator -> LabVIEW VI -> Protocol Buses -> Connected Devices."""
    protos = profile.get("protocols") or []
    devs = profile.get("instruments") or []
    cms = profile.get("comm_state_machines") or []

    if not protos:
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 120" style="width:100%;height:auto;display:block;margin:0 auto">'
            '<rect x="16" y="18" width="648" height="84" rx="12" fill="#0f172a" stroke="#475569" stroke-width="1.5" stroke-dasharray="6,4"/>'
            '<text x="340" y="54" fill="#cbd5e1" font-size="13" font-weight="700" text-anchor="middle" font-family="Segoe UI,sans-serif">No hardware bus detected</text>'
            '<text x="340" y="76" fill="#94a3b8" font-size="11" text-anchor="middle" font-family="Segoe UI,sans-serif">Pure software / UI / math VI (no VISA, SCPI, Modbus, TCP, DAQmx, CAN, or DLL evidence found).</text>'
            '</svg>'
        )

    proto_heights = []
    for p in protos[:8]:
        nlines = min(3, len(p.get("resources") or [])) + min(3, len(p.get("steps") or [])) + 1
        proto_heights.append(max(78, 42 + nlines * 14))
    col2_h = sum(proto_heights) + max(0, len(proto_heights) - 1) * 14

    dev_list = devs[:8] if devs else [{"device": "Connected Hardware / Target", "evidence": ["Inferred from active bus"]}]
    dev_h = len(dev_list) * 66 + max(0, len(dev_list) - 1) * 10
    total_h = max(230, 56 + max(col2_h, dev_h))
    w = 980

    # Column X coordinates
    x_op, w_op = 18, 175
    x_vi, w_vi = 225, 215
    x_pr, w_pr = 478, 255
    x_dv, w_dv = 770, 192

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {total_h}" style="width:100%;height:auto;display:block;margin:0 auto">',
        '<defs><marker id="iArr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/></marker></defs>',
        f'<text x="18" y="22" fill="#67e8f9" font-size="11.5" font-weight="700" font-family="Segoe UI,sans-serif">{_esc(title, 65)}</text>',
        f'<text x="{x_op}" y="40" fill="#94a3b8" font-size="9.5" font-weight="700" font-family="Consolas,monospace">OPERATOR / UI</text>',
        f'<text x="{x_vi}" y="40" fill="#94a3b8" font-size="9.5" font-weight="700" font-family="Consolas,monospace">LABVIEW VI / STATES</text>',
        f'<text x="{x_pr}" y="40" fill="#94a3b8" font-size="9.5" font-weight="700" font-family="Consolas,monospace">PROTOCOLS &amp; STEPS</text>',
        f'<text x="{x_dv}" y="40" fill="#94a3b8" font-size="9.5" font-weight="700" font-family="Consolas,monospace">DETECTED DEVICES</text>',
    ]

    mid_y = 52 + (total_h - 62) / 2
    op_y, op_h = mid_y - 44, 88
    parts.append(_svg_box(x_op, op_y, w_op, op_h, "Operator / FP", ["Start / Stop Test", "Setpoints & Paths", "Charts & Status"], "#0e243d", "#22d3ee", "UI"))

    vi_lines = []
    if cms:
        sm = cms[0]
        vi_lines.append(f"Enum: {sm['name']}")
        vi_lines.extend(sm["states"][:5])
    else:
        vi_lines.append(f"{len(protos)} active bus(es)")
        vi_lines.extend(p.get("short", "") for p in protos[:4])
    vi_h = max(96, 44 + min(6, len(vi_lines)) * 14)
    vi_y = mid_y - vi_h / 2
    parts.append(_svg_box(x_vi, vi_y, w_vi, vi_h, "LabVIEW VI", vi_lines, "#1e1b4b", "#a855f7", "CTRL"))

    # Arrow OP -> VI
    parts.append(f'<line x1="{x_op + w_op}" y1="{mid_y:.1f}" x2="{x_vi}" y2="{mid_y:.1f}" stroke="#22d3ee" stroke-width="1.6" marker-end="url(#iArr)"/>')

    # Column 3: Protocols
    py = 52 + max(0, (total_h - 62 - col2_h) / 2)
    proto_centers: List[float] = []
    for p, ph in zip(protos[:8], proto_heights):
        lines: List[str] = []
        if p.get("resources"):
            lines.append("Res: " + ", ".join(p["resources"][:2]))
        if p.get("steps"):
            lines.append("Flow: " + " → ".join(s["step"].split("/")[0].strip() for s in p["steps"][:3]))
        if len(p.get("steps") or []) > 3:
            lines.append("  → " + " → ".join(s["step"].split("/")[0].strip() for s in p["steps"][3:6]))
        if p.get("related_subvis"):
            lines.append("SubVI: " + p["related_subvis"][0])
        parts.append(_svg_box(x_pr, py, w_pr, ph, p["name"], lines, "#052e16", "#22c55e", p.get("short", "BUS")))
        cy = py + ph / 2
        proto_centers.append(cy)
        cx1, cx2 = x_vi + w_vi + 18, x_pr - 18
        parts.append(
            f'<path d="M {x_vi + w_vi} {mid_y:.1f} C {cx1} {mid_y:.1f}, {cx2} {cy:.1f}, {x_pr} {cy:.1f}" '
            f'fill="none" stroke="#a855f7" stroke-opacity="0.7" stroke-width="1.4" marker-end="url(#iArr)"/>'
        )
        py += ph + 14

    # Column 4: Devices
    dy = 52 + max(0, (total_h - 62 - dev_h) / 2)
    for d in dev_list:
        ev_lines = (d.get("evidence") or [])[:2]
        parts.append(_svg_box(x_dv, dy, w_dv, 66, d["device"], ev_lines, "#3a2504", "#f59e0b", "HW"))
        dcy = dy + 33
        # Connect from nearest protocol box
        src_cy = min(proto_centers, key=lambda c: abs(c - dcy))
        cx1, cx2 = x_pr + w_pr + 18, x_dv - 18
        parts.append(
            f'<path d="M {x_pr + w_pr} {src_cy:.1f} C {cx1} {src_cy:.1f}, {cx2} {dcy:.1f}, {x_dv} {dcy:.1f}" '
            f'fill="none" stroke="#f59e0b" stroke-opacity="0.65" stroke-width="1.4" marker-end="url(#iArr)"/>'
        )
        dy += 76

    parts.append("</svg>")
    return "\n".join(parts)


def build_instrument_mermaid(profile: Dict[str, Any]) -> str:
    """Mermaid sequenceDiagram documenting communication flow between Operator, VI, Protocols & Devices."""
    protos = profile.get("protocols") or []
    devs = profile.get("instruments") or []
    lines = [
        "sequenceDiagram",
        "  participant OP as Operator",
        "  participant VI as LabVIEW VI",
    ]
    if not protos:
        lines += [
            "  OP->>VI: Start VI",
            "  VI-->>OP: Pure software output (no hardware bus detected)",
        ]
        return "\n".join(lines)

    for idx, p in enumerate(protos[:6], 1):
        lines.append(f"  participant P{idx} as {_san_mermaid(p.get('short') or p['name'], 22)}")
    for idx, d in enumerate(devs[:3], 1):
        lines.append(f"  participant D{idx} as {_san_mermaid(d['device'], 22)}")

    lines.append("  OP->>VI: Configure & Start Test")
    for idx, p in enumerate(protos[:6], 1):
        steps = p.get("steps") or []
        if steps:
            for s in steps[:4]:
                sname = _san_mermaid(s["step"], 26)
                if "read" in sname.lower() or "query" in sname.lower():
                    lines.append(f"  P{idx}-->>VI: {sname}")
                else:
                    lines.append(f"  VI->>P{idx}: {sname}")
        else:
            lines.append(f"  VI->>P{idx}: {_san_mermaid(p.get('evidence') or p['name'], 30)}")
        if devs:
            di = ((idx - 1) % min(3, len(devs))) + 1
            lines.append(f"  P{idx}->>D{di}: Exchange data")
    lines.append("  VI-->>OP: Display status, logs & error cluster")
    return "\n".join(lines)


def diff_instrument_profiles(pa: Dict[str, Any], pb: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two instrument profiles (protocols, resources, steps, detected devices)."""
    map_a = {p["name"]: p for p in (pa.get("protocols") or [])}
    map_b = {p["name"]: p for p in (pb.get("protocols") or [])}
    sa, sb = set(map_a), set(map_b)

    per_proto: List[Dict[str, Any]] = []
    for nm in sorted(sa & sb):
        ra = set(map_a[nm].get("resources") or [])
        rb = set(map_b[nm].get("resources") or [])
        sta = {s["step"] for s in (map_a[nm].get("steps") or [])}
        stb = {s["step"] for s in (map_b[nm].get("steps") or [])}
        if ra != rb or sta != stb:
            per_proto.append({
                "name": nm,
                "resources_added": sorted(rb - ra),
                "resources_removed": sorted(ra - rb),
                "steps_added": sorted(stb - sta),
                "steps_removed": sorted(sta - stb),
            })

    da = {d["device"] for d in (pa.get("instruments") or [])}
    db = {d["device"] for d in (pb.get("instruments") or [])}
    return {
        "protocols_added": sorted(sb - sa),
        "protocols_removed": sorted(sa - sb),
        "protocols_changed": per_proto,
        "instruments_added": sorted(db - da),
        "instruments_removed": sorted(da - db),
    }
