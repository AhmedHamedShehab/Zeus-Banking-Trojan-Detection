# Zeus-like Banking Trojan — Incident Response Playbook

## Trigger
Correlated evidence of suspicious autorun persistence, unexpected process path, browser-associated outbound activity, or protected credential-store access. A single generic event is not enough to label a host infected with Zeus.

## 1. Triage
- Confirm host, user, event time, alert IDs and source of telemetry.
- Preserve logs, file metadata and relevant memory/disk evidence.
- Determine whether the suspected binary is known, signed, and located in an unusual directory.
- Do not open/run the file. Compute SHA-256 and consult trusted reputation/intelligence sources.

## 2. Containment
- If compromise is credible, isolate the endpoint using approved EDR/network controls.
- Notify incident response, security operations and affected system owner.
- Protect banking sessions from a clean device; contact financial institution through verified channels if credentials may be exposed.
- Do not delete evidence before acquisition.

## 3. Eradication and recovery
- Reimage from trusted media when compromise is confirmed and scope warrants it.
- Reset credentials from a clean device; revoke sessions/tokens and review MFA.
- Remove persistence only after evidence preservation and approval.
- Patch OS/browser, restore from known-good backups and monitor.

## 4. Lessons learned
- Review phishing controls, endpoint application control, browser hardening, MFA, egress monitoring and user awareness.
- Record root cause, affected assets, confidence, evidence hashes and residual risk.
