# SPDX-License-Identifier: Apache-2.0
"""Test metadata helper and the actual route functions without importing models."""
import ast
import asyncio
import base64
from contextlib import closing
import json
import logging
import math
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import native_metadata as native
import native_content

TOKEN = "x" * 32
AUTH = "Bearer " + TOKEN
CREDENTIALS = {"native-fixture": TOKEN}
IDENTITY = {"agent_id": "native-fixture", "computer_name": "fixture-host"}
ITEM = {
    "FilePath": "sub/fixture.html",
    "Hash": "a" * 64,
    "LastModified": "2026-12-31T12:00:00Z",
    "FileSize": 4,
    "Entropy": 1.0,
    "AnalysisStatus": "not_analyzed",
}


class HTTPException(Exception):
    def __init__(self, status_code, detail):
        self.status_code = status_code
        super().__init__(detail)


class FakeRequest:
    def __init__(self, body, headers=None):
        self.body = json.dumps(body).encode()
        self.headers = headers or {}

    async def stream(self):
        yield self.body

    async def json(self):
        return json.loads(self.body)


class MetadataTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "shell_sweep_ml.db"
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("CREATE TABLE agents (agent_id TEXT UNIQUE, computer_name TEXT, last_checkin TEXT)")
            conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY)")
        self.data = {**IDENTITY, "results": [dict(ITEM)]}

    def tearDown(self):
        self.tmp.cleanup()

    def send(self, data=None, authorization=AUTH):
        return native.handle(self.db, data or self.data, authorization, results=True, credentials=CREDENTIALS)

    def test_idempotent_metadata_no_analysis(self):
        self.assertEqual(self.send(), {"mode": "metadata-v1", "accepted": 1})
        self.send()
        with closing(sqlite3.connect(self.db)) as conn, conn:
            self.assertEqual(native.count_metadata(conn), 1)
            row = conn.execute("SELECT sha256, analysis_status FROM native_metadata").fetchone()
            self.assertEqual(row, (ITEM["Hash"], "not_analyzed"))
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM agents").fetchone()[0], 1)

    def test_auth_and_validation(self):
        for data, auth in [
            (self.data, None),
            (self.data, "Bearer wrong"),
            ({**self.data, "agent_id": "native-other"}, AUTH),
            ({**self.data, "results": [{**ITEM, "Content": "AAAA"}]}, AUTH),
            ({**self.data, "results": [{**ITEM, "FilePath": "../outside.html"}]}, AUTH),
            ({**self.data, "results": [{**ITEM, "AnalysisStatus": "Webshell detected"}]}, AUTH),
            ({**self.data, "results": [{**ITEM, "FileSize": True}]}, AUTH),
            ({**self.data, "results": [{**ITEM, "Entropy": float("nan")}]}, AUTH),
            ({**self.data, "results": [ITEM] * 101}, AUTH),
        ]:
            with self.subTest(data=data, auth=auth), self.assertRaises(native.ProtocolError):
                self.send(data, auth)
        with closing(sqlite3.connect(self.db)) as conn, conn:
            self.assertEqual(native.count_metadata(conn), 0)

    def test_legacy_entropy_includes_unicode_symbols(self):
        tree = ast.parse(Path(__file__).with_name("run.py").read_text())
        function = next(node for node in tree.body
                        if isinstance(node, ast.FunctionDef) and node.name == "calculate_entropy")
        env = {"math": math}
        exec(compile(ast.Module(body=[function], type_ignores=[]), "entropy_seam", "exec"), env)
        entropy = env["calculate_entropy"]
        self.assertEqual(entropy(""), 0)
        self.assertEqual(entropy("aaaa"), 0)
        self.assertAlmostEqual(entropy("aabb"), 1)
        self.assertAlmostEqual(entropy("aabb😀😀"), math.log2(3))
        self.assertAlmostEqual(entropy("😀🚀"), 1)

    def test_route_seam_and_legacy_behavior(self):
        # Extract only exact route functions from run.py; do not import or
        # initialize upstream DB, model pickles, rule files or external APIs.
        tree = ast.parse(Path(__file__).with_name("run.py").read_text())
        names = {"native_agent_request", "require_legacy_identity", "agent_checkin", "receive_agent_results"}
        found = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in names]
        self.assertEqual({n.name for n in found}, names)
        for n in found:
            n.decorator_list = []
        code = compile(ast.Module(body=found, type_ignores=[]), "route_seam", "exec")
        prediction_calls = []
        legacy_inserts = []
        checkins = []
        def predict(content):
            prediction_calls.append(content)
            return "legacy-digest", "legacy-verdict"
        env = {"Request": FakeRequest, "HTTPException": HTTPException, "JSONResponse": lambda x:x,
               "native_metadata": native, "native_content":native_content, "json":json, "sqlite3":sqlite3, "base64":base64, "logging":logging,
               "predict_file_content":predict, "calculate_entropy":lambda x:0,
               "calculate_std_dev":lambda x:0, "load_settings":lambda:type("Settings",(),{"yara_enabled":False})(),
               "insert_into_db":lambda *args:legacy_inserts.append(args),
               "update_agent_checkin":lambda *args:checkins.append(args)}
        exec(code, env)
        headers = {native.HEADER:native.MODE, "authorization":AUTH}
        with patch.object(native, "handle", side_effect=lambda path,data,authorization,results: original_handle(self.db,data,authorization,results=results,credentials=CREDENTIALS)):
            checkin = asyncio.run(env["agent_checkin"](FakeRequest(IDENTITY, headers)))
            self.assertTrue(checkin["checked_in"])
            response = asyncio.run(env["receive_agent_results"](FakeRequest(self.data, headers)))
            self.assertEqual(response["accepted"], 1)
            self.assertEqual(prediction_calls, [])
            with self.assertRaises(HTTPException) as cm:
                asyncio.run(env["receive_agent_results"](FakeRequest(self.data, {})))
            self.assertEqual(cm.exception.status_code, 401)
            with self.assertRaises(HTTPException) as cm:
                asyncio.run(env["receive_agent_results"](FakeRequest(self.data, {native.HEADER:native.MODE})))
            self.assertEqual(cm.exception.status_code, 401)
            oversized = FakeRequest(self.data, headers)
            oversized.body = b" " * (native.MAX_BODY + 1)
            with self.assertRaises(HTTPException) as cm:
                asyncio.run(env["receive_agent_results"](oversized))
            self.assertEqual(cm.exception.status_code, 413)
        legacy = {"agent_id":"legacy-fixture","computer_name":"fixture-host","results":[{k:v for k,v in ITEM.items() if k not in ("Entropy","AnalysisStatus")}]}
        legacy["results"][0]["Content"] = base64.b64encode(b"test").decode()
        response=asyncio.run(env["receive_agent_results"](FakeRequest(legacy)))
        self.assertEqual(prediction_calls, ["test"])
        self.assertEqual(len(legacy_inserts), 1)
        self.assertIn("processed", response["message"])
        self.assertEqual(checkins,[("legacy-fixture","fixture-host")])


original_handle = native.handle
if __name__ == "__main__":
    unittest.main()
