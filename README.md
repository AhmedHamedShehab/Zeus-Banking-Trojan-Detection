# Project 7 — Detecting and Analyzing the Zeus Banking Trojan

## Purpose
A defensive, reproducible malware-analysis project covering Zeus/Zbot banking-trojan behavior, safe static triage, synthetic host/network telemetry, detection engineering, incident response and reporting.

**Safety boundary:** no Zeus executable, loader, credential stealer, exploit, C2 server, or live malware is included. The lab never executes malware and never contacts external infrastructure. The included events are synthetic and use documentation-only IP addresses and `.example` domains.

## Quick start (Windows)
1. Install Python 3.10+.
2. Extract this folder.
3. Double-click `START_LAB.bat`.
4. Open http://127.0.0.1:8091.
5. Run `GENERATE_EVIDENCE.bat` to create the synthetic Zeus-like incident.
6. Refresh the dashboard.

Linux/macOS:
```bash
python3 app/analyzer.py --input data/sample_artifact.txt
python3 scripts/generate_telemetry.py
python3 app/detector.py
python3 app/server.py
```

## What is implemented
- Read-only artifact triage: SHA-256, file size, PE header check, printable strings and heuristic capability indicators.
- Synthetic telemetry generator representing suspicious persistence, browser/process behavior and outbound HTTP activity.
- Python correlation engine and web dashboard.
- YARA heuristic rule, Sigma examples, Suricata local rule examples, and Splunk SPL searches.
- MITRE ATT&CK mapping, Volatility 3 workflow, incident response playbook, report and presentation.

## Important interpretation
Zeus is a malware family with multiple variants. A string match, registry Run key, HTTP POST, or generic banking-related behavior is not proof that a file is Zeus. The included YARA rule is a **heuristic triage rule**, not a family attribution signature. Validate findings against trusted threat-intelligence sources and a known sample hash. The synthetic results demonstrate detection logic only; they are not findings from a real Zeus specimen.

## Real-sample workflow (optional, not required)
If your instructor supplies an authorized sample, analyze it only in a disposable, isolated malware-analysis VM with no bridged networking, no shared folders/clipboard, no personal credentials, and a revertible snapshot. Prefer static analysis first. Do not execute the sample on a normal workstation. This package deliberately does not provide or fetch malware.

## Test
```bash
python -m unittest discover -s tests -v
```

## Screenshot note
Images in `screenshots/` are illustrative mockups of the local lab dashboard and example analyst views. They are not screenshots from a live Zeus infection or a live malware sandbox.
