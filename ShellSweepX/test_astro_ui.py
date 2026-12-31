"""Actual optional Astro mount and summary with synthetic records only."""
import asyncio
import importlib
import json
import os
import re
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from test_container_smoke import Model, Vectorizer, request

SOURCE = Path(__file__).resolve().parent

def seed(server, demo=False):
    """Synthetic detector labels are fixtures, not evidence of malware."""
    count = 1248 if demo else 3
    flagged = 38 if demo else 1
    now = datetime.now()
    with server.get_db_connection() as conn:
        for i in range(count):
            name = f"synthetic-fixture-{i:04d}.{('html','txt','asp','php')[i%4]}"
            created = (now-timedelta(days=(i*7)%170)).isoformat(sep=" ")
            conn.execute("INSERT INTO findings (sha256,file_name,result,file_size,content,created_at) VALUES (?,?,?,?,?,?)",
                (f"{i:064x}",name,"Webshell detected" if i<flagged else "Clean",32,"synthetic harmless placeholder",created))
        for i in range(4 if demo else 1):
            conn.execute("INSERT INTO agents (agent_id,computer_name,last_checkin) VALUES (?,?,?)",
                (f"synthetic-agent-{i+1:02d}",f"lab-node-{i+1:02d}",(now-timedelta(minutes=i*15)).isoformat()))
        # Only count_metadata reads this table. Use the actual schema from the existing module.
        server.native_metadata.initialize(conn)
        for i in range(84 if demo else 2):
            conn.execute("INSERT INTO native_metadata (agent_id,file_path,sha256,last_modified,file_size,entropy,analysis_status,received_at) VALUES (?,?,?,?,?,?,?,?)",
                ("synthetic-agent-01",f"synthetic-{i}.html",f"{i+count:064x}",now.isoformat(),32,2.0,"not_analyzed",now.isoformat()))

class AstroUI(unittest.TestCase):
    def test_actual_ui_and_existing_routes(self):
        self.assertTrue((SOURCE/"ui/dist/index.html").is_file(),"Build the Astro UI before running the integration test")
        import joblib
        old = Path.cwd()
        with tempfile.TemporaryDirectory() as temp:
            os.chdir(temp)
            try:
                Path("static").mkdir()
                shutil.copytree(SOURCE/"templates", "templates")
                Path("yara_rules").mkdir()
                with patch.object(joblib,"load",side_effect=[Model(),Vectorizer()]):
                    server = importlib.import_module("run")
                try:
                    seed(server)
                    call=lambda path:asyncio.run(request(server.app,"GET",path))
                    status,body=call("/ui/summary")
                    self.assertEqual(status,200)
                    self.assertEqual(json.loads(body),{"files_scanned":3,"webshells_detected":1,"detection_rate":33.33,"active_agents":1,"metadata_candidates":2})
                    self.assertNotIn(b"synthetic harmless placeholder",body)
                    status,body=call("/ui/")
                    self.assertEqual(status,200)
                    self.assertIn(b"ShellSweepX",body)
                    assets = re.findall(rb'["\'](/ui/_astro/[^"\']+\.(?:js|css))["\']', body)
                    self.assertTrue(any(path.endswith(b".js") for path in assets), "Expected built Astro JS asset")
                    self.assertTrue(any(path.endswith(b".css") for path in assets), "Expected built Astro CSS asset")
                    for asset in assets:
                        asset_status, asset_body = call(asset.decode())
                        self.assertEqual(asset_status,200,asset)
                        self.assertTrue(asset_body,asset)

                    # Generated templates retain existing controls but are never public assets.
                    for key, markers in {"analysis": (b"upload-form", b"search-form", b"triageWithAI"), "agents": (b"agent-table", b"config-form", b"agents.js"), "settings": (b"gpt_api_key", b"claude_api_key", b"yara-rules-list")}.items():
                        status, body = call("/"+key)
                        self.assertEqual(status,200,key)
                        self.assertIn(('data-astro-workspace="'+key+'"').encode(),body)
                        self.assertNotIn(b'{{ settings.',body)
                        for marker in markers:
                            self.assertIn(marker,body)
                        status,_=call("/ui/server-template/"+key+"/")
                        self.assertEqual(status,404,key)
                    self.assertEqual(server.workspace_template_dirs(Path(temp)/"missing-ui"), "templates")
                    # No credentials are baked into a public asset. Server-rendered settings
                    # stay behind the same existing route, with a harmless test-only value.
                    server.save_settings(server.Settings(gpt_api_key="synthetic-test-only-key"))
                    status,body=call("/settings")
                    self.assertEqual(status,200)
                    self.assertIn(b"synthetic-test-only-key",body)
                    status,body=call("/ui/")
                    self.assertNotIn(b"synthetic-test-only-key",body)
                    for path in ("/","/analysis","/agents","/settings","/api/chart_data","/api/recent_detections","/api/agents"):
                        status,_=call(path)
                        self.assertEqual(status,200,path)
                finally:
                    server.DB_POOL.close()
            finally:
                os.chdir(old)

if __name__=="__main__":
    unittest.main()
