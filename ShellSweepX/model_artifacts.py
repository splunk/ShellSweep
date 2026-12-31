"""Validate locally provisioned, trusted ShellSweepX model artifacts.

Hashes detect corruption and version mismatch, not provenance. Operators must
independently trust the model directory and authorize its deployment.
"""
import hashlib
import json
from pathlib import Path

import joblib
from train_model import runtime_versions

MAX_BYTES = 32 * 1024 * 1024


def load_verified_models(directory, expected_manifest_sha256, *, allow_fixture=False):
    root = Path(directory).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("model directory must be local")
    manifest_path = root / "model_manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file() or manifest_path.stat().st_size > 1024 * 1024:
        raise ValueError("missing or invalid model manifest")
    raw_manifest = manifest_path.read_bytes()
    if not isinstance(expected_manifest_sha256, str) or hashlib.sha256(raw_manifest).hexdigest() != expected_manifest_sha256:
        raise ValueError("model manifest does not match the administrator-approved SHA-256")
    manifest = json.loads(raw_manifest)
    if manifest.get("format") != "shellsweep-model-v1":
        raise ValueError("unsupported model format")
    if manifest.get("purpose") == "synthetic_fixture_only" and not allow_fixture:
        raise ValueError("synthetic fixture model cannot be deployed")
    if manifest.get("purpose") not in ("review_candidate", "synthetic_fixture_only"):
        raise ValueError("invalid model purpose")
    if manifest.get("versions") != runtime_versions():
        raise ValueError("model runtime versions differ; rebuild in the target environment")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict) or set(artifacts) != {"model.pkl", "vectorizer.pkl"}:
        raise ValueError("invalid model artifact manifest")
    # Only deserialize administrator-provisioned exact bytes after verification.
    # The bytes are opened once to eliminate a path replacement between checks.
    import io
    files = []
    for name in ("model.pkl", "vectorizer.pkl"):
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("model artifacts must be regular files")
        with path.open("rb") as f:
            data = f.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES or hashlib.sha256(data).hexdigest() != artifacts[name]:
            raise ValueError("model artifact checksum or size mismatch")
        files.append(data)
    return tuple(joblib.load(io.BytesIO(data)) for data in files)
