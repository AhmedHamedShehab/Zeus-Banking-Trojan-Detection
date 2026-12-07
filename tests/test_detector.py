import sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"app"))
from detector import detect
class TestZeusLab(unittest.TestCase):
 def test_run_key_alert(self):
  e=[{"event_id":"1","event_type":"registry_set","registry_path":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","host":"H"}]
  self.assertEqual(detect(e)[0]["rule_id"],"ZEUS-101")
 def test_browser_post_correlation(self):
  e=[{"event_id":"1","event_type":"process_start","host":"H","image":"iexplore.exe"},{"event_id":"2","event_type":"network_http","host":"H","method":"POST"}]
  self.assertTrue(any(a["rule_id"]=="ZEUS-102" for a in detect(e)))
 def test_credential_access_alert(self):
  e=[{"event_id":"1","event_type":"credential_access_suspected","host":"H"}]
  self.assertTrue(any(a["rule_id"]=="ZEUS-103" for a in detect(e)))
 def test_http_post_without_browser_no_correlation(self):
  e=[{"event_id":"1","event_type":"network_http","host":"H","method":"POST"}]
  self.assertFalse(any(a["rule_id"]=="ZEUS-102" for a in detect(e)))
if __name__=="__main__":unittest.main()
