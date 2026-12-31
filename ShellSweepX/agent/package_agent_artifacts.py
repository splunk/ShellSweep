# SPDX-License-Identifier: Apache-2.0
"""Package the six checksum-verified CI artifacts for a read-only server mount."""
import argparse
import hashlib
import json
from pathlib import Path
import re

TARGETS = {f"{os}-{arch}": "shellsweep-agent.exe" if os == "windows" else "shellsweep-agent"
           for os in ("windows", "linux", "darwin") for arch in ("amd64", "arm64")}
VERSION = re.compile(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}(?:-[A-Za-z0-9][A-Za-z0-9.-]{0,31})?\Z")
MAX_ARTIFACT = 32 * 1024 * 1024

def package(source, output, version):
    if not VERSION.fullmatch(version):
        raise ValueError("invalid immutable version")
    source = Path(source).resolve(strict=True)
    output = Path(output)
    if output.exists():
        raise FileExistsError("bundle already exists")
    data_by_target, checksums = {}, {}
    for target, name in TARGETS.items():
        artifact = source / ("shellsweep-agent-" + target)
        binary = artifact / name
        checksum = artifact / "SHA256SUMS.txt"
        if artifact.is_symlink() or binary.is_symlink() or checksum.is_symlink() or not binary.is_file() or not checksum.is_file():
            raise ValueError("missing or unsafe artifact")
        if checksum.stat().st_size > 1024 or not 0 < binary.stat().st_size <= MAX_ARTIFACT:
            raise ValueError("artifact size out of bounds")
        entry = checksum.read_text(encoding="ascii").strip().split()
        with binary.open("rb") as f:
            data = f.read(MAX_ARTIFACT + 1)
        digest = hashlib.sha256(data).hexdigest()
        if len(data) > MAX_ARTIFACT or entry != [digest, name]:
            raise ValueError("artifact SHA-256 mismatch")
        data_by_target[target] = data
        checksums[target] = digest
    output.mkdir()
    for target, name in TARGETS.items():
        dest = output / version / target
        dest.mkdir(parents=True)
        (dest / name).write_bytes(data_by_target[target])
        (dest / "SHA256SUMS.txt").write_text(f"{checksums[target]}  {name}\n", encoding="ascii")
    (output / "manifest.json").write_text(json.dumps({version: checksums}, indent=2) + "\n", encoding="utf-8")
    print(f"Packaged {len(TARGETS)} verified binaries for {version}")

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--version", required=True)
    a = p.parse_args()
    package(a.source, a.output, a.version)
