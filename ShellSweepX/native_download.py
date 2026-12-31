# SPDX-License-Identifier: Apache-2.0
"""Opt-in delivery of administrator-provisioned, hash-pinned native artifacts.

No server-side downloads or arbitrary paths. Fail closed on platforms without
descriptor-relative no-follow open support.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

VERSION = re.compile(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}(?:-[A-Za-z0-9][A-Za-z0-9.-]{0,31})?\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
PLATFORMS = {"windows": "shellsweep-agent.exe", "linux": "shellsweep-agent", "darwin": "shellsweep-agent"}
ARCHITECTURES = {"amd64", "arm64"}
MAX_ARTIFACT = 32 * 1024 * 1024


class DownloadError(Exception):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


def get_artifact(version, platform, architecture, authorization, *, environment=None):
    env = os.environ if environment is None else environment
    root = env.get("SHELLSWEEP_ARTIFACT_ROOT")
    manifest_text = env.get("SHELLSWEEP_ARTIFACT_MANIFEST")
    token = env.get("SHELLSWEEP_DOWNLOAD_TOKEN")
    if not root or not manifest_text or not isinstance(token, str) or not 32 <= len(token) <= 512 or not token.isascii() or not token.isprintable():
        raise DownloadError(404, "Agent downloads are not configured")
    if not isinstance(authorization, str) or len(authorization) > 520 or not hmac.compare_digest(
            authorization.encode("utf-8"), ("Bearer " + token).encode("ascii")):
        raise DownloadError(401, "Agent download authorization required")
    if not isinstance(version, str) or not VERSION.fullmatch(version) or platform not in PLATFORMS or architecture not in ARCHITECTURES:
        raise DownloadError(404, "Artifact not found")
    try:
        if len(manifest_text) > 128 * 1024:
            raise ValueError("manifest too large")
        manifest = json.loads(manifest_text)
        entries = manifest.get(version) if type(manifest) is dict else None
        digest = entries.get(platform + "-" + architecture) if type(entries) is dict else None
    except (ValueError, TypeError):
        raise DownloadError(503, "Artifact manifest unavailable")
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise DownloadError(404, "Artifact not found")
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NONBLOCK"):
        raise DownloadError(503, "Safe artifact storage unavailable")
    root_path = Path(root)
    try:
        if not root_path.is_absolute() or root_path.resolve(strict=True) != root_path or root_path == root_path.parent:
            raise DownloadError(503, "Artifact storage unavailable")
    except (OSError, RuntimeError):
        raise DownloadError(503, "Artifact storage unavailable")
    # All relative components below are fixed allowlist values or a strictly
    # validated version. The manifest supplies digests only, never paths.
    filename = PLATFORMS[platform]
    descriptors = []
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
        # Open each component from the filesystem root with O_NOFOLLOW.
        # This avoids trusting a pathname that was only checked earlier.
        current = os.open(root_path.anchor, flags)
        descriptors.append(current)
        for component in (*root_path.parts[1:], version, platform + "-" + architecture):
            current = os.open(component, flags, dir_fd=current)
            descriptors.append(current)
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
        descriptors.append(fd)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 1 <= before.st_size <= MAX_ARTIFACT:
            raise DownloadError(404, "Artifact not found")
        with os.fdopen(os.dup(fd), "rb") as artifact:
            data = artifact.read(MAX_ARTIFACT + 1)
        after = os.fstat(fd)
        if len(data) != before.st_size or len(data) > MAX_ARTIFACT or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
            raise DownloadError(503, "Artifact verification failed")
        if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest):
            raise DownloadError(503, "Artifact verification failed")
        # Return the already verified byte snapshot, never reopen by pathname.
        return filename, digest, data
    except OSError:
        raise DownloadError(404, "Artifact not found")
    finally:
        for fd in reversed(descriptors):
            os.close(fd)
