"""Real SDK request/response serialization with an offline HTTP transport; real FastAPI/YARA/SQLite routes."""
import hashlib,importlib,json,os,tempfile,sys,unittest
from pathlib import Path
from unittest.mock import patch
import httpx2 as httpx
import joblib
from openai import OpenAI
from anthropic import Anthropic
from fastapi.testclient import TestClient
import ai_analysis

class Model:
    def predict(self,rows):return [0]*len(rows)
class Vectorizer:
    def transform(self,rows):return rows

BENIGN=b"<html><body>synthetic harmless fixture</body></html>"
RULE='rule fixture_literal { strings: $a = "synthetic harmless fixture" condition: $a }'
OTHER_RULE='rule fixture_other { strings: $a = "different harmless phrase" condition: $a }'

class LegacyApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.oldcwd=os.getcwd()
        os.chdir(self.tmp.name)
        Path("static").mkdir();Path("templates").mkdir()
        sys.modules.pop("run",None)
        with patch.object(joblib,"load",side_effect=[Model(),Vectorizer()]):
            self.server=importlib.import_module("run")
        self.client=TestClient(self.server.app)
        self.digest=hashlib.sha256(BENIGN).hexdigest()
        response=self.client.post("/upload",files={"files":("fixture.html",BENIGN,"text/html")})
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json()["results"][0]["sha256"],self.digest)
    def tearDown(self):
        self.client.close()
        self.server.DB_POOL.close()
        sys.modules.pop("run",None)
        os.chdir(self.oldcwd)
        self.tmp.cleanup()
    def stored(self):
        return self.server.DB_POOL.execute("SELECT analysis,last_analyzed_timestamp,yara_matches FROM findings WHERE sha256=?",(self.digest,)).fetchone()
    def settings(self,**kw):
        self.server.save_settings(self.server.Settings(**kw))
    def triage(self):
        return self.client.post("/triage_with_ai",data={"sha256":self.digest})
    def provider(self,cls,handler,**kw):
        return cls(api_key="fixture-not-a-real-key",http_client=httpx.Client(transport=httpx.MockTransport(handler)),max_retries=0,**kw)
    def test_openai_real_sdk_and_persistence(self):
        self.settings(gpt_api_key="fixture-key",ai_prompt="Analyze this test data")
        seen=[]
        def handler(req):
            data=json.loads(req.content);seen.append(data)
            self.assertEqual(req.url.path,"/v1/chat/completions")
            self.assertEqual(data["model"],"gpt-6-luna")
            self.assertEqual(data["messages"],[{"role":"system","content":"Analyze this test data"},{"role":"user","content":BENIGN.decode()}])
            self.assertIs(data["store"],False)
            self.assertEqual(data["max_completion_tokens"],2048)
            return httpx.Response(200,json={"id":"chatcmpl-test","object":"chat.completion","created":1,"model":"gpt-6-luna","choices":[{"index":0,"message":{"role":"assistant","content":"Benign fixture analysis."},"finish_reason":"stop"}]})
        with patch.object(ai_analysis,"OpenAI",side_effect=lambda **kw:self.provider(OpenAI,handler,base_url="https://api.openai.com/v1")),patch.dict(os.environ,{"SHELLSWEEP_OPENAI_MODEL":"gpt-6-luna"}):
            response=self.triage()
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json(),{"analysis":"Benign fixture analysis."})
        self.assertEqual(len(seen),1)
        self.assertEqual(self.stored()[0],"Benign fixture analysis.")
        self.assertTrue(self.stored()[1])
    def test_claude_real_sdk_text_blocks(self):
        self.settings(claude_api_key="fixture-key",ai_prompt="Analyze this test data")
        seen=[]
        def handler(req):
            data=json.loads(req.content);seen.append(data)
            self.assertEqual(req.url.path,"/v1/messages")
            self.assertEqual(data["model"],"claude-sonnet-5-5")
            self.assertEqual(data["system"],"Analyze this test data")
            self.assertEqual(data["messages"],[{"role":"user","content":BENIGN.decode()}])
            return httpx.Response(200,json={"id":"msg_test","type":"message","role":"assistant","model":"claude-sonnet-5-5","content":[{"type":"thinking","thinking":"fixture-only reasoning block","signature":"fixture-signature"},{"type":"text","text":"Benign example."},{"type":"text","text":"No action."}],"stop_reason":"end_turn","stop_sequence":None,"usage":{"input_tokens":10,"output_tokens":10}})
        with patch.object(ai_analysis,"Anthropic",side_effect=lambda **kw:self.provider(Anthropic,handler,base_url="https://api.anthropic.com")),patch.dict(os.environ,{"SHELLSWEEP_CLAUDE_MODEL":"claude-sonnet-5-5"}):
            response=self.triage()
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json(),{"analysis":"Benign example.\nNo action."})
        self.assertEqual(self.stored()[0],"Benign example.\nNo action.")
        self.assertEqual(len(seen),1)
    def test_provider_failure_and_empty_response_do_not_update(self):
        self.settings(gpt_api_key="fixture-key")
        # Uploads already stamp an analysis timestamp; provider errors must preserve prior state.
        self.server.DB_POOL.execute("UPDATE findings SET analysis=?, last_analyzed_timestamp=? WHERE sha256=?",("Existing verified fixture analysis","2026-01-01T00:00:00",self.digest))
        self.server.DB_POOL.commit()
        before=self.stored()[:2]
        def fail(req):
            return httpx.Response(401,json={"error":{"message":"fixture sensitive provider detail","type":"invalid_request_error","code":"invalid_api_key"}})
        with patch.object(ai_analysis,"OpenAI",side_effect=lambda **kw:self.provider(OpenAI,fail,base_url="https://api.openai.com/v1")):
            response=self.triage()
        self.assertEqual(response.status_code,502)
        self.assertNotIn("sensitive provider detail",response.text)
        self.assertEqual(self.stored()[:2],before)
        def partial(req):
            return httpx.Response(200,json={"id":"chatcmpl-test","object":"chat.completion","created":1,"model":"gpt-6-luna","choices":[{"index":0,"message":{"role":"assistant","content":"truncated"},"finish_reason":"length"}]})
        with patch.object(ai_analysis,"OpenAI",side_effect=lambda **kw:self.provider(OpenAI,partial,base_url="https://api.openai.com/v1")):
            response=self.triage()
        self.assertEqual(response.status_code,502)
        self.assertEqual(self.stored()[:2],before)
    def test_no_key_and_input_bound(self):
        self.assertEqual(self.triage().status_code,400)
        self.settings(gpt_api_key="fixture-key")
        self.server.DB_POOL.execute("UPDATE findings SET content=? WHERE sha256=?",("benign "*20000,self.digest))
        self.server.DB_POOL.commit()
        with patch.object(ai_analysis,"OpenAI") as factory:
            self.assertEqual(self.triage().status_code,400)
            factory.assert_not_called()
    def test_yara_crud_rescan_and_settings(self):
        # Actual literal compile and persisted match (no execution or malicious data).
        self.assertEqual(self.client.post("/add_yara_rule",json={"filename":"example","content":RULE}).status_code,200)
        self.assertEqual(self.client.post("/save_settings",data={"yara_enabled":"on","ai_prompt":"fixture"},follow_redirects=False).status_code,303)
        self.assertTrue(self.server.load_settings().yara_enabled)
        self.assertTrue(self.server.load_yara_rules()["example.yar"]["is_valid"])
        self.assertEqual(self.client.post("/scan_database_with_yara").status_code,200)
        self.assertEqual(self.stored()[2],"fixture_literal")
        self.assertEqual(self.client.post("/update_yara_rule",json={"filename":"example.yar","content":OTHER_RULE}).status_code,200)
        self.assertEqual(self.client.post("/scan_database_with_yara").status_code,200)
        self.assertEqual(self.stored()[2],"")
        self.assertEqual(self.client.post("/delete_yara_rule",json={"filename":"example.yar"}).status_code,200)
        self.assertFalse(Path("yara_rules/example.yar").exists())
    def test_rule_names_do_not_escape_directory(self):
        for action in ("add","update","delete"):
            response=self.client.post("/"+action+"_yara_rule",json={"filename":"../outside.yar","content":RULE})
            self.assertEqual(response.status_code,400)
        self.assertFalse(Path("outside.yar").exists())
        self.assertEqual(self.client.post("/add_yara_rule",json={"filename":"invalid","content":"not a yara rule"}).status_code,400)
        self.assertFalse(Path("yara_rules/invalid.yar").exists())

if __name__=="__main__":
    unittest.main()
