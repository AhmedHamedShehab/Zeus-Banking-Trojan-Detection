import json
from pathlib import Path
from datetime import datetime,timezone,timedelta
ROOT=Path(__file__).resolve().parents[1];OUT=ROOT/"data/telemetry.jsonl"
now=datetime.now(timezone.utc)
rows=[
{"event_id":"ZEUS-LAB-001","event_type":"process_start","host":"WIN-LAB-01","image":"C:\\Users\\lab\\AppData\\Roaming\\svchost.exe","parent":"explorer.exe","timestamp":now.isoformat(),"details":"Synthetic unusual executable path"},
{"event_id":"ZEUS-LAB-002","event_type":"registry_set","host":"WIN-LAB-01","image":"C:\\Users\\lab\\AppData\\Roaming\\svchost.exe","registry_path":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","timestamp":(now+timedelta(seconds=2)).isoformat(),"details":"Synthetic autorun value created"},
{"event_id":"ZEUS-LAB-003","event_type":"process_start","host":"WIN-LAB-01","image":"C:\\Program Files\\Internet Explorer\\iexplore.exe","parent":"explorer.exe","timestamp":(now+timedelta(seconds=3)).isoformat(),"details":"Synthetic browser process"},
{"event_id":"ZEUS-LAB-004","event_type":"network_http","host":"WIN-LAB-01","destination":"198.51.100.25","domain":"update-check.example","method":"POST","uri":"/submit","timestamp":(now+timedelta(seconds=4)).isoformat(),"details":"Synthetic outbound HTTP event; documentation IP/domain"},
{"event_id":"ZEUS-LAB-005","event_type":"credential_access_suspected","host":"WIN-LAB-01","image":"C:\\Users\\lab\\AppData\\Roaming\\svchost.exe","target":"browser protected storage (simulated)","timestamp":(now+timedelta(seconds=5)).isoformat(),"details":"Synthetic protected-store access telemetry"}]
OUT.parent.mkdir(exist_ok=True,parents=True);OUT.write_text("".join(json.dumps(x)+"\n" for x in rows),encoding="utf-8")
print(f"Wrote {len(rows)} synthetic events to {OUT}")
