"""Read-only artifact triage. Never executes or loads the target file."""
import argparse, hashlib, json, re
from pathlib import Path
KEYWORDS={
 "possible_keylogging":["GetAsyncKeyState","SetWindowsHookEx","GetForegroundWindow"],
 "possible_http_c2":["InternetOpenA","InternetConnectA","HttpSendRequestA","WinHttpSendRequest"],
 "possible_registry_persistence":["RegSetValueExA","CurrentVersion\\\\Run","CurrentVersion/Run"],
 "possible_browser_interaction":["Internet Explorer","chrome.exe","firefox.exe","banking form"]
}
def analyze(path):
 p=Path(path); data=p.read_bytes()
 text=data.decode("latin-1",errors="ignore")
 strings=re.findall(r"[ -~]{5,}",text)
 hits={k:sorted({term for term in terms if term.lower() in text.lower()}) for k,terms in KEYWORDS.items()}
 hits={k:v for k,v in hits.items() if v}
 return {"file_name":p.name,"size_bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),
         "pe_header":data[:2]==b"MZ","printable_string_count":len(strings),
         "strings_preview":strings[:30],"heuristic_indicators":hits,
         "verdict":"REVIEW" if hits or data[:2]==b"MZ" else "NO_HEURISTIC_MATCH",
         "warning":"Heuristic triage only; this output does not identify Zeus or prove maliciousness."}
if __name__=="__main__":
 ap=argparse.ArgumentParser();ap.add_argument("--input",default="data/sample_artifact.txt");ap.add_argument("--output",default="reports/static_triage.json");a=ap.parse_args()
 result=analyze(a.input);Path(a.output).parent.mkdir(parents=True,exist_ok=True);Path(a.output).write_text(json.dumps(result,indent=2))
 print(json.dumps(result,indent=2))
