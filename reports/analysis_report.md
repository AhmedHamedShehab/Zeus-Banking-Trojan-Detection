# Project 7 — Zeus Banking Trojan Detection and Analysis Report

## Executive summary
This defensive lab demonstrates a safe workflow for triaging suspected Zeus-like banking-trojan artifacts and correlating host/network telemetry. Zeus is historically associated with banking credential theft, browser/form data collection and command-and-control communications. Multiple variants exist; family attribution requires sample-specific evidence.

## Analysis methodology
1. Read-only static triage: SHA-256, file size, PE header check, printable strings and heuristic API/string review.
2. Host telemetry: process creation, registry autorun changes and potential credential-store access.
3. Network telemetry: correlate browser process activity with outbound HTTP requests and destination context.
4. Detection: YARA heuristic, Sigma examples, Suricata example and Splunk SPL.
5. Memory workflow: Volatility 3 process tree, command-line and network artifact review.
6. Incident response: triage, containment, eradication, recovery and lessons learned.

## Lab results
The synthetic test dataset contains a suspicious executable-path process event, Run-key write, browser process, outbound HTTP POST to a documentation-only destination and simulated protected-store access. The detector creates three alerts:
- ZEUS-101: suspicious Run-key persistence — high
- ZEUS-102: browser-associated outbound HTTP POST — medium
- ZEUS-103: potential credential-access behavior — high

These are expected simulated detections, not observations from a real Zeus specimen.

## Limitations
No live malware was downloaded or executed. No actual memory dump or PCAP was analyzed. The YARA rule is heuristic and can generate false positives. No family attribution, infection confirmation or real IOC conclusion is claimed.
