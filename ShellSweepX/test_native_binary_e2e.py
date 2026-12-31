# SPDX-License-Identifier: Apache-2.0
"""Linux container integration: actual Go CLI, TLS, and FastAPI with synthetic model stubs."""
import hashlib
import importlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from unittest.mock import patch


class SyntheticModel:
    def __init__(self, classifier):
        self.calls = 0
        self.classifier = classifier

    def predict(self, rows):
        self.calls += 1
        return self.classifier.predict(rows)


def fixture_certificates(directory):
    """Create a disposable CA and a server certificate valid only for loopback."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ShellSweep disposable CI root")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                       key_encipherment=False, data_encipherment=False,
                                       key_agreement=False, key_cert_sign=True, crl_sign=True,
                                       encipher_only=None, decipher_only=None), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    leaf = (x509.CertificateBuilder().subject_name(leaf_name).issuer_name(ca_name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    ca_path = directory / "ca.pem"
    cert_path = directory / "server.pem"
    key_path = directory / "server-key.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    key_path.chmod(0o600)
    return ca_path, cert_path, key_path


class NativeBinaryE2E(unittest.TestCase):
    def test_native_binary_to_real_app(self):
        # Fail closed unless running in a Linux network namespace with only lo.
        if not Path("/sys/class/net/lo").exists() or set(os.listdir("/sys/class/net")) != {"lo"}:
            self.fail("This test requires a Linux container with --network none")
        binary = Path(os.environ["SHELLSWEEP_TEST_AGENT_BINARY"]).resolve(strict=True)
        source = Path(__file__).resolve().parent
        import joblib
        import uvicorn
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve()
            os.chdir(directory)
            server = None
            worker = None
            server_socket = None
            app_module = None
            try:
                Path("static").mkdir()
                shutil.copytree(source / "templates", "templates")
                Path("yara_rules").mkdir()
                ca_path, cert_path, key_path = fixture_certificates(directory)
                empty_trust_dir = directory / "no-system-roots"
                empty_trust_dir.mkdir()
                # Train a tiny in-memory model on harmless fixture categories only.
                # This exercises sklearn's actual API, not detection accuracy.
                from sklearn.feature_extraction.text import TfidfVectorizer
                from sklearn.linear_model import LogisticRegression
                samples = ["html synthetic harmless fixture", "html synthetic harmless content",
                           "html harmless fixture", "orchard zebra fruit", "orchard fruit banana",
                           "zebra banana orchard"]
                vectorizer = TfidfVectorizer()
                classifier = LogisticRegression(random_state=0).fit(vectorizer.fit_transform(samples), [0, 0, 0, 1, 1, 1])
                model = SyntheticModel(classifier)
                token = "synthetic-test-only-" + "x" * 32
                native_id = "native-lab"
                with patch.object(joblib, "load", side_effect=[model, vectorizer]) as stub_load, patch.dict(
                    os.environ, {"SHELLSWEEP_NATIVE_TOKENS": json.dumps({native_id: token}),
                                 "SHELLSWEEP_NATIVE_CONTENT_AGENTS": json.dumps([native_id])}
                ):
                    # The test has no access to the upstream model files and
                    # cannot deserialize them: both joblib.load calls are stubs.
                    app_module = importlib.import_module("run")
                    self.assertEqual(stub_load.call_count, 2)
                    literal = 'rule fixture_literal { strings: $s = "synthetic harmless fixture" condition: $s }'
                    yara_settings = app_module.Settings(yara_enabled=True, yara_rules={"fixture_literal.yar": {"is_valid": True, "content": literal}})
                    settings_patch = patch.object(app_module, "load_settings", return_value=yara_settings)
                    settings_patch.start()
                    self.addCleanup(settings_patch.stop)
                    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    server_socket.bind(("127.0.0.1", 0))
                    server_socket.listen()
                    port = server_socket.getsockname()[1]
                    server = uvicorn.Server(uvicorn.Config(
                        app_module.app, host="127.0.0.1", port=port,
                        ssl_certfile=str(cert_path), ssl_keyfile=str(key_path),
                        access_log=False, log_level="error", lifespan="off",
                    ))
                    worker = threading.Thread(target=lambda: server.run(sockets=[server_socket]), daemon=True)
                    worker.start()
                    deadline = time.monotonic() + 10
                    while not server.started and worker.is_alive() and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertTrue(server.started, "loopback TLS server did not start")

                    root = directory / "web-root"
                    root.mkdir()
                    sample = b"<html>synthetic harmless fixture</html>"
                    candidate_path = "fixture.html"
                    (root / candidate_path).write_bytes(sample)
                    # Same entropy candidate signal as the standard native scanner.
                    policy = directory / "policy.json"
                    policy.write_text(json.dumps({"file_extensions": {".html": [{"operation": "gt", "value": 0}]}}))
                    origin = f"https://127.0.0.1:{port}"
                    enrollment = ["-server", origin, "-agent-id", native_id, "-computer-name", "synthetic-lab"]
                    env = os.environ.copy()
                    env["SHELLSWEEP_NATIVE_TOKEN"] = token
                    env["SSL_CERT_FILE"] = str(ca_path)
                    env["SSL_CERT_DIR"] = str(empty_trust_dir)

                    def agent(*args, environment=env):
                        return subprocess.run([str(binary), *args], env=environment,
                                              capture_output=True, text=True, timeout=20, check=False)

                    scan_args = ["scan", "-root", str(root), "-config", str(policy), *enrollment]
                    # A different CA trust bundle must fail TLS; no bypass.
                    untrusted = dict(env, SSL_CERT_FILE=str(directory / "missing-ca.pem"))
                    failed = agent(*scan_args, environment=untrusted)
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertIn("metadata delivery failed", failed.stderr)
                    with closing(sqlite3.connect("shell_sweep_ml.db")) as conn:
                        self.assertEqual(conn.execute("SELECT COUNT(*) FROM agents").fetchone()[0], 0)
                    self.assertEqual(model.calls, 0)

                    scan = agent(*scan_args)
                    self.assertEqual(scan.returncode, 0, scan.stderr)
                    report = json.loads(scan.stdout)
                    self.assertFalse(report["partial"])
                    self.assertEqual(report["files_checked"], 1)
                    self.assertEqual(len(report["results"]), 1)
                    candidate = report["results"][0]
                    digest = hashlib.sha256(sample).hexdigest()
                    self.assertEqual(candidate["FilePath"], candidate_path)
                    self.assertEqual(candidate["Hash"], digest)
                    self.assertEqual(candidate["AnalysisStatus"], "not_analyzed")
                    self.assertNotIn("Content", candidate)
                    with closing(sqlite3.connect("shell_sweep_ml.db")) as conn:
                        self.assertEqual(conn.execute("SELECT COUNT(*) FROM native_metadata").fetchone()[0], 1)
                        self.assertEqual(conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)
                    self.assertEqual(model.calls, 0)
                    report_file = directory / "reviewed-report.json"
                    report_file.write_text(scan.stdout)
                    args = ["submit-reviewed", "-root", str(root), "-report", str(report_file),
                            "-path", candidate_path, "-sha256", digest, *enrollment]
                    self.assertEqual(agent(*args).returncode, 2)  # no explicit confirmation
                    self.assertEqual(model.calls, 0)
                    confirmed = [*args, "-confirm", f"{origin}|{candidate_path}|{digest}"]
                    for _ in range(2):  # exact replay must not create another finding
                        reviewed = agent(*confirmed)
                        self.assertEqual(reviewed.returncode, 0, reviewed.stderr)
                        self.assertIn("analysis acknowledged", reviewed.stdout)
                    self.assertEqual(model.calls, 1)
                    with closing(sqlite3.connect("shell_sweep_ml.db")) as conn:
                        row = conn.execute("SELECT sha256,file_name,result,file_size,content,yara_matches FROM findings").fetchall()
                        self.assertEqual(row, [(digest, candidate_path, "File seems benign", len(sample), sample.decode(), "fixture_literal")])
                        self.assertEqual(conn.execute("SELECT COUNT(*) FROM native_content_analysis").fetchone()[0], 1)
                        self.assertEqual(app_module.native_metadata.count_metadata(conn), 0)
            finally:
                if server is not None:
                    server.should_exit = True
                if worker is not None:
                    worker.join(timeout=10)
                    self.assertFalse(worker.is_alive(), "TLS fixture did not shut down")
                if server_socket is not None:
                    server_socket.close()
                if app_module is not None:
                    app_module.DB_POOL.close()
                os.chdir(original_directory)


if __name__ == "__main__":
    unittest.main()
