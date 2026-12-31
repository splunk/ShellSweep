# SPDX-License-Identifier: Apache-2.0
"""Tests for authorized single-candidate content review, with model/YARA mocked."""
import ast
import asyncio
import base64
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import native_metadata as metadata
import native_content as content
from test_native_metadata import FakeRequest, HTTPException, IDENTITY, AUTH, CREDENTIALS

RAW = b"<html>synthetic fixture</html>"
ITEM = {"FilePath":"index.html","Hash":hashlib.sha256(RAW).hexdigest(),
        "LastModified":"2026-12-31T12:00:00Z","FileSize":len(RAW),
        "Entropy":3.0,"AnalysisStatus":"not_analyzed"}


class ReviewedContentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "db.sqlite"
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("CREATE TABLE agents (agent_id TEXT UNIQUE, computer_name TEXT, last_checkin TEXT)")
            conn.execute("""CREATE TABLE findings (
                sha256 TEXT,file_name TEXT,result TEXT,file_size INTEGER,content TEXT,
                entropy REAL,std_dev REAL,yara_matches TEXT,created_at TEXT,
                submitted_timestamp TEXT,last_analyzed_timestamp TEXT,submitting_agents TEXT
            )""")
        metadata.handle(self.db,{**IDENTITY,"results":[ITEM]},AUTH,results=True,credentials=CREDENTIALS)
        self.payload={**IDENTITY,"results":[{**ITEM,"Content":base64.b64encode(RAW).decode()}]}
        self.calls=[]

    def tearDown(self):
        self.tmp.cleanup()

    def analyze(self, text):
        self.calls.append(text)
        return "File seems benign", 1.0, 2.0, ""

    def send(self,payload=None,authorization=AUTH,allowed=None):
        return content.handle(self.db,payload or self.payload,authorization,self.analyze,
                              credentials=CREDENTIALS,allowed_agents=["native-fixture"] if allowed is None else allowed)

    def test_exact_candidate_and_idempotence(self):
        self.assertEqual(self.send()["sha256"],ITEM["Hash"])
        self.assertEqual(self.send()["analysis_status"],"analyzed")
        self.assertEqual(self.calls, [RAW.decode()])
        with closing(sqlite3.connect(self.db)) as conn:
            self.assertEqual(conn.execute("SELECT sha256,content,result FROM findings").fetchall(),
                             [(ITEM["Hash"],RAW.decode(),"File seems benign")])
            self.assertEqual(metadata.count_metadata(conn),0)

    def test_reject_without_analysis(self):
        for payload,auth,allowed in [
            (self.payload,None,None),
            (self.payload,AUTH,[]),
            ({**self.payload,"results":self.payload["results"]*2},AUTH,None),
            ({**IDENTITY,"results":[{**self.payload["results"][0],"Content":"AAAA"}]},AUTH,None),
            ({**IDENTITY,"results":[{**self.payload["results"][0],"FilePath":"other.html"}]},AUTH,None),
            ({**IDENTITY,"results":[{**self.payload["results"][0],"FileSize":content.MAX_CONTENT+1}]},AUTH,None),
        ]:
            with self.subTest(auth=auth,allowed=allowed),self.assertRaises(metadata.ProtocolError):
                self.send(payload,auth,allowed)
        self.assertEqual(self.calls,[])

    def test_actual_route_seam(self):
        tree=ast.parse(Path(__file__).with_name("run.py").read_text())
        names={"receive_agent_results","native_content_request","analyze_reviewed_content"}
        found=[node for node in tree.body if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name in names]
        self.assertEqual({node.name for node in found},names)
        for node in found:
            node.decorator_list=[]
        calls=[]
        def predict(text):
            calls.append("model")
            self.assertEqual(text,RAW.decode())
            return "ignored-decoded-digest","File seems benign"
        def yara(text,rules):
            calls.append("yara")
            return ["fixture-rule"]
        env={"Request":FakeRequest,"JSONResponse":lambda x:x,"HTTPException":HTTPException,"json":json,
             "native_metadata":metadata,"native_content":content,"predict_file_content":predict,
             "load_settings":lambda:type("Settings",(),{"yara_enabled":True,"yara_rules":{"fixture":{}}})(),
             "yara_scan":yara,"calculate_entropy":lambda x:1.0,"calculate_std_dev":lambda x:2.0}
        exec(compile(ast.Module(body=found,type_ignores=[]),"content_route_seam","exec"),env)
        original=content.handle
        headers={metadata.HEADER:content.MODE,"authorization":AUTH}
        with patch.object(content,"handle",side_effect=lambda db,data,auth,analyze:original(self.db,data,auth,analyze,credentials=CREDENTIALS,allowed_agents=["native-fixture"])):
            ack=asyncio.run(env["receive_agent_results"](FakeRequest(self.payload,headers)))
            self.assertEqual(ack["analysis_status"],"analyzed")
            self.assertEqual(calls,["model","yara"])
            too_big=FakeRequest(self.payload,headers)
            too_big.body=b" "*(content.MAX_BODY+1)
            with self.assertRaises(HTTPException) as cm:
                asyncio.run(env["receive_agent_results"](too_big))
            self.assertEqual(cm.exception.status_code,413)
        self.assertEqual(calls,["model","yara"])


if __name__=="__main__":
    unittest.main()
