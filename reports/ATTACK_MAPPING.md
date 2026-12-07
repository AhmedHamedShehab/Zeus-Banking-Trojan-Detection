# MITRE ATT&CK Mapping — Zeus / Zeus Panda context

MITRE ATT&CK's Zeus Panda entry (S0330) documents, among others:
- T1071.001 — Application Layer Protocol: Web Protocols (HTTP C2)
- T1547.001 — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder

Additional behavior mappings used as analytic hypotheses in this lab:
- T1115 — Clipboard Data (validate before mapping)
- T1555 — Credentials from Password Stores (generic protected-store access; validate exact behavior)

The synthetic detections map only the behaviors modeled in the lab. The Zeus Panda software entry is a related variant profile and should not be treated as an exact description of every Zeus/Zbot sample.
