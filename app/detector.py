import json
from pathlib import Path
from collections import defaultdict
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parents[1]; EVENTS=ROOT/"data/telemetry.jsonl"; ALERTS=ROOT/"reports/alerts.json"
def read_events():
 if not EVENTS.exists(): return []
 out=[]
 for line in EVENTS.read_text().splitlines():
  try: out.append(json.loads(line))
  except: pass
 return out
def detect(events):
 alerts=[]
 # Persistence: suspicious Run-key write by an unexpected process
 for e in events:
  if e.get("event_type")=="registry_set" and "CurrentVersion\\Run" in e.get("registry_path",""):
   alerts.append(make("ZEUS-101","Suspicious Run-key persistence","high","T1547.001",e,
      "A process wrote a Windows Run key; validate signer, path and change authorization."))
 # Browser process/network context
 by_host=defaultdict(list)
 for e in events:
  if e.get("event_type") in ("process_start","network_http"):
   by_host[e.get("host","unknown")].append(e)
 for host,rows in by_host.items():
  browser=any(e.get("event_type")=="process_start" and e.get("image","").lower().endswith(("iexplore.exe","chrome.exe","firefox.exe")) for e in rows)
  outbound=any(e.get("event_type")=="network_http" and e.get("method")=="POST" for e in rows)
  if browser and outbound:
   e=next(x for x in rows if x.get("event_type")=="network_http" and x.get("method")=="POST")
   alerts.append(make("ZEUS-102","Browser-associated outbound HTTP POST","medium","T1071.001",e,
     "Correlate browser process, destination reputation and endpoint telemetry; HTTP POST alone is not malicious."))
 # Potential credential access telemetry
 for e in events:
  if e.get("event_type")=="credential_access_suspected":
   alerts.append(make("ZEUS-103","Potential credential-access behavior","high","T1555",e,
      "Review process identity and protected-store access; do not infer credential theft from a single event."))
 return alerts
def make(rule,name,severity,tech,e,description):
 return {"alert_id":rule+"-"+str(sum(ord(c) for c in e.get("event_id",""))%100000).zfill(5),
 "rule_id":rule,"name":name,"severity":severity,"technique":tech,
 "host":e.get("host","unknown"),"timestamp":e.get("timestamp",""),"event_id":e.get("event_id"),
 "details":description,"status":"Open","created_at":datetime.now(timezone.utc).isoformat()}
def run():
 events=read_events(); alerts=detect(events); ROOT.joinpath("reports/alerts.json").write_text(json.dumps(alerts,indent=2))
 print(f"Analyzed {len(events)} synthetic events; generated {len(alerts)} alerts.")
 for a in alerts: print(a["rule_id"],a["name"],a["severity"],a["technique"])
 return alerts
if __name__=="__main__":run()
