from flask import Flask,render_template_string,jsonify
from pathlib import Path
import sys,json
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"app"))
from detector import read_events,run
app=Flask(__name__)
PAGE="""<html><head><meta http-equiv='refresh' content='10'><title>Zeus Detection Lab</title><style>
body{background:#0b1220;color:#eaf1fa;font:15px Arial;padding:28px}h1{margin-bottom:5px}.muted{color:#9eb0c6}.cards{display:flex;gap:15px;margin:24px 0}.card{background:#1a2b43;padding:20px;border-radius:10px;min-width:170px}.num{font-size:32px;font-weight:bold}table{border-collapse:collapse;width:100%;background:#17283e}td,th{padding:13px;text-align:left;border-bottom:1px solid #344861}.high{color:#ff8e8e}.medium{color:#ffd17a}small{color:#a4b6cb}.warning{margin-top:22px;color:#ffc98c}</style></head><body>
<h1>Zeus Banking Trojan — Detection & Analysis Lab</h1><div class='muted'>Synthetic telemetry · host and network correlation · defensive analysis</div>
<div class='cards'><div class='card'>EVENTS<div class='num'>{{n}}</div></div><div class='card'>ALERTS<div class='num'>{{a|length}}</div></div><div class='card'>HIGH<div class='num'>{{high}}</div></div><div class='card'>DETECTION RULES<div class='num'>3</div></div></div>
<h2>Correlated alerts</h2><table><tr><th>Rule</th><th>Detection</th><th>Severity</th><th>Host</th><th>ATT&amp;CK</th><th>Status</th></tr>
{% for x in a %}<tr><td>{{x.rule_id}}</td><td>{{x.name}}<br><small>{{x.details}}</small></td><td class='{{x.severity}}'>{{x.severity|upper}}</td><td>{{x.host}}</td><td>{{x.technique}}</td><td>{{x.status}}</td></tr>{% else %}<tr><td colspan='6'>No alerts. Run GENERATE_EVIDENCE.bat.</td></tr>{% endfor %}</table>
<h2>Recent telemetry</h2><table><tr><th>ID</th><th>Type</th><th>Host</th><th>Process / Destination</th><th>Detail</th></tr>{% for e in ev %}<tr><td>{{e.event_id}}</td><td>{{e.event_type}}</td><td>{{e.host}}</td><td>{{e.get('image',e.get('destination','-'))}}</td><td>{{e.get('details',e.get('registry_path',''))}}</td></tr>{% endfor %}</table>
<div class='warning'>LAB ONLY — Synthetic events. This is not a live Zeus sample analysis or a vendor SIEM interface.</div></body></html>"""
@app.route("/")
def home():
 ev=read_events();a=run();return render_template_string(PAGE,n=len(ev),a=a,high=sum(x["severity"]=="high" for x in a),ev=ev[::-1][:20])
@app.route("/api/alerts")
def alerts():return jsonify(run())
@app.route("/health")
def health():return jsonify(status="ok",events=len(read_events()))
if __name__=="__main__":app.run(host="127.0.0.1",port=8091)
