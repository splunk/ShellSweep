# SPDX-License-Identifier: Apache-2.0
"""Download route tests using inert bytes only, without importing bundled models."""
import ast
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import native_download as download

TOKEN = "fixture-download-token-" + "x" * 32
AUTH = "Bearer " + TOKEN
VERSION = "0.1.0-preview"
DATA = b"Not an executable: inert synthetic fixture."


class HttpError(Exception):
    def __init__(self, status_code, detail):
        self.status_code = status_code
        super().__init__(detail)


class Request:
    def __init__(self, authorization):
        self.headers = {"authorization": authorization}


@unittest.skipUnless(os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW"), "Safe descriptor opens unavailable")
class NativeDownloadTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.target = self.root / VERSION / "windows-amd64" / "shellsweep-agent.exe"
        self.target.parent.mkdir(parents=True)
        self.target.write_bytes(DATA)
        self.digest = hashlib.sha256(DATA).hexdigest()
        self.env = {"SHELLSWEEP_ARTIFACT_ROOT": str(self.root),
                    "SHELLSWEEP_ARTIFACT_MANIFEST": json.dumps({VERSION: {"windows-amd64": self.digest}}),
                    "SHELLSWEEP_DOWNLOAD_TOKEN": TOKEN}

    def tearDown(self):
        self.tmp.cleanup()

    def send(self, version=VERSION, platform="windows", architecture="amd64", authorization=AUTH, environment=None):
        return download.get_artifact(version, platform, architecture, authorization,
                                     environment=self.env if environment is None else environment)

    def check_error(self, status, *args, **kwargs):
        with self.assertRaises(download.DownloadError) as cm:
            self.send(*args, **kwargs)
        self.assertEqual(cm.exception.status, status)

    def test_pinned_fixture(self):
        filename, digest, body = self.send()
        self.assertEqual((filename, digest, body), ("shellsweep-agent.exe", self.digest, DATA))
        self.target.write_bytes(DATA + b" altered")
        self.check_error(503)

    def test_auth_disabled_and_scope(self):
        self.check_error(404, environment={})
        self.check_error(401, authorization=None)
        self.check_error(401, authorization="Bearer wrong")
        for version, platform, architecture in [
            ("../0.1.0", "windows", "amd64"),
            (VERSION, "../windows", "amd64"),
            (VERSION, "windows", "../amd64"),
            (VERSION, "windows", "386"),
            (VERSION, "linux", "amd64"),
            ("0.0.1", "windows", "amd64"),
        ]:
            self.check_error(404, version, platform, architecture)
        self.target.unlink()
        self.check_error(404)

    def test_symlink_and_nonregular_rejected(self):
        self.target.unlink()
        outside = self.root / "outside"
        outside.write_bytes(DATA)
        self.target.symlink_to(outside)
        self.check_error(404)
        self.target.unlink()
        self.target.mkdir()
        self.check_error(404)
        self.target.rmdir()
        self.target.parent.rmdir()
        outside_dir = self.root / "elsewhere"
        outside_dir.mkdir()
        (outside_dir / self.target.name).write_bytes(DATA)
        self.target.parent.symlink_to(outside_dir, target_is_directory=True)
        self.check_error(404)
        alias = self.root / "root-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.check_error(503, environment={**self.env, "SHELLSWEEP_ARTIFACT_ROOT": str(alias)})

    def test_route_attachment_contract(self):
        route = next(n for n in ast.parse(Path(__file__).with_name("run.py").read_text()).body
                     if isinstance(n, ast.FunctionDef) and n.name == "download_native_agent")
        route.decorator_list = []
        env = {"Request": Request, "native_download": download, "HTTPException": HttpError,
               "Response": lambda **kwargs: kwargs}
        exec(compile(ast.Module(body=[route], type_ignores=[]), "download_route_seam", "exec"), env)
        with patch.dict(os.environ, self.env, clear=True):
            result = env["download_native_agent"](Request(AUTH), VERSION, "windows", "amd64")
            self.assertEqual(result["content"], DATA)
            self.assertEqual(result["media_type"], "application/octet-stream")
            self.assertEqual(result["headers"]["Content-Disposition"], 'attachment; filename="shellsweep-agent.exe"')
            self.assertEqual(result["headers"]["X-ShellSweep-SHA256"], self.digest)
            self.assertEqual(result["headers"]["Cache-Control"], "private, no-store")
            self.assertEqual(result["headers"]["X-Content-Type-Options"], "nosniff")
            with self.assertRaises(HttpError) as cm:
                env["download_native_agent"](Request(None), VERSION, "windows", "amd64")
            self.assertEqual(cm.exception.status_code, 401)


if __name__ == "__main__":
    unittest.main()
