# SPDX-License-Identifier: Apache-2.0
"""Container smoke test with synthetic inputs, never deserializes bundled models."""
import asyncio
import base64
import hashlib
import importlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

class Model:
    def predict(self, rows):
        return [0 for _ in rows]

class Vectorizer:
    def transform(self, rows):
        return rows

async def request(app, method, path, payload=None, headers=()):
    body = json.dumps(payload).encode() if payload is not None else b""
    received = False
    messages = []
    async def receive():
        nonlocal received
        if received:
            return {"type": "http.disconnect"}
        received = True
        return {"type": "http.request", "body": body, "more_body": False}
    async def send(message):
        messages.append(message)
    scope = {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1", "method": method, "scheme": "http",
        "path": path, "raw_path": path.encode(), "query_string": b"",
        "root_path": "", "headers": [(b"host", b"testserver"),
            (b"content-type", b"application/json")] + list(headers),
        "client": ("127.0.0.1", 1), "server": ("testserver", 80),
    }
    await app(scope, receive, send)
    return next(m["status"] for m in messages if m["type"] == "http.response.start"), b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")

class ContainerSmoke(unittest.TestCase):
    def test_actual_app_routes(self):
        import joblib
        source = Path(__file__).resolve().parent
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                Path("static").mkdir()
                shutil.copytree(source / "templates", "templates")
                Path("yara_rules").mkdir()
                token = "synthetic-test-token-" + "x" * 32
                headers = [(b"x-shellsweep-mode", b"metadata-v1"), (b"authorization", ("Bearer " + token).encode())]
                # Do not open or execute any bundled model. The stub is purely deterministic.
                with patch.object(joblib, "load", side_effect=[Model(), Vectorizer()]), patch.dict(os.environ, {"SHELLSWEEP_NATIVE_TOKENS": json.dumps({"native-lab": token}), "SHELLSWEEP_NATIVE_CONTENT_AGENTS": json.dumps(["native-lab"])}):
                    server = importlib.import_module("run")
                    self.addCleanup(server.DB_POOL.close)
                    artifact_root = Path(tmp).resolve() / "artifacts"
                    artifact_target = artifact_root / "0.1.0-preview" / "windows-amd64"
                    artifact_target.mkdir(parents=True)
                    artifact_bytes = b"Synthetic artifact fixture, not an executable"
                    (artifact_target / "shellsweep-agent.exe").write_bytes(artifact_bytes)
                    download_env = patch.dict(os.environ, {
                        "SHELLSWEEP_ARTIFACT_ROOT": str(artifact_root),
                        "SHELLSWEEP_ARTIFACT_MANIFEST": json.dumps({"0.1.0-preview": {"windows-amd64": hashlib.sha256(artifact_bytes).hexdigest()}}),
                        "SHELLSWEEP_DOWNLOAD_TOKEN": token,
                    })
                    download_env.start()
                    self.addCleanup(download_env.stop)

                    call = lambda *args, **kwargs: asyncio.run(request(server.app, *args, **kwargs))
                    download_path = "/api/agent_download/0.1.0-preview/windows/amd64"
                    status, body = call("GET", download_path)
                    self.assertEqual(status, 401, body)
                    status, body = call("GET", download_path, headers=[(b"authorization", ("Bearer " + token).encode())])
                    self.assertEqual((status, body), (200, artifact_bytes))
                    data = b"<html>synthetic harmless fixture</html>"
                    digest = hashlib.sha256(data).hexdigest()
                    ident = {"agent_id": "native-lab", "computer_name": "synthetic-lab"}
                    status, body = call("POST", "/api/agent_checkin", ident, headers)
                    self.assertEqual(status, 200, body)
                    candidate = {"FilePath": "fixture.html", "Hash": digest, "LastModified": "2026-01-01T00:00:00Z", "FileSize": len(data), "Entropy": 3.9, "AnalysisStatus": "not_analyzed"}
                    status, body = call("POST", "/api/agent_results", dict(ident, results=[candidate]), headers)
                    self.assertEqual(status, 200, body)
                    self.assertEqual(json.loads(body)["accepted"], 1)
                    content_headers = [(b"x-shellsweep-mode", b"content-v1"), (b"authorization", ("Bearer " + token).encode())]
                    status, body = call("POST", "/api/agent_results", dict(ident, results=[dict(candidate, Content=base64.b64encode(data).decode())]), content_headers)
                    self.assertEqual(status, 200, body)
                    self.assertEqual(json.loads(body)["analysis_status"], "analyzed")
                    legacy = {"agent_id": "legacy-fixture", "computer_name": "synthetic-lab", "results": [{"FilePath": "fixture.html", "Hash": digest, "LastModified": "2026-01-01T00:00:00Z", "FileSize": len(data), "Content": base64.b64encode(data).decode()}]}
                    status, body = call("POST", "/api/agent_results", legacy)
                    self.assertEqual(status, 200, body)
                    status, body = call("GET", "/")
                    self.assertEqual(status, 200, body[:500])
                    self.assertIn(b"Native Metadata Candidates (Not Analyzed)", body)
                    for page in ("/agents", "/settings", "/analysis"):
                        status, body = call("GET", page)
                        self.assertEqual(status, 200, (page, body[:500]))
            finally:
                os.chdir(original_directory)

if __name__ == "__main__":
    unittest.main()
