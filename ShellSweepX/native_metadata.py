# SPDX-License-Identifier: Apache-2.0
"""Opt-in protocol for native agent metadata. No file content or ML analysis."""
import hmac
import json
import math
import os
import re
import sqlite3
from datetime import datetime, timezone

MODE = "metadata-v1"
HEADER = "x-shellsweep-mode"
MAX_BODY = 256 * 1024
MAX_RESULTS = 100
ID = re.compile(r"native-[A-Za-z0-9_-]{1,64}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class ProtocolError(Exception):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


def validate_identity(data, authorization, credentials=None):
    if type(data) is not dict:
        raise ProtocolError(400, "Expected JSON object")
    agent_id, computer_name = data.get("agent_id"), data.get("computer_name")
    if not isinstance(agent_id, str) or not ID.fullmatch(agent_id):
        raise ProtocolError(400, "Invalid native agent ID")
    if not isinstance(computer_name, str) or not 1 <= len(computer_name) <= 128 or not computer_name.isprintable():
        raise ProtocolError(400, "Invalid computer name")
    if credentials is None:
        try:
            credentials = json.loads(os.environ.get("SHELLSWEEP_NATIVE_TOKENS", "{}"))
        except (ValueError, TypeError):
            raise ProtocolError(503, "Native enrollment unavailable")
    token = credentials.get(agent_id) if isinstance(credentials, dict) else None
    if not isinstance(token, str) or not 32 <= len(token) <= 512 or not token.isascii() or not token.isprintable():
        raise ProtocolError(401, "Native agent not authorized")
    expected = ("Bearer " + token).encode("ascii")
    if not isinstance(authorization, str) or not hmac.compare_digest(authorization.encode("utf-8"), expected):
        raise ProtocolError(401, "Native agent not authorized")
    return agent_id, computer_name


def result_row(item):
    expected = {"FilePath", "Hash", "LastModified", "FileSize", "Entropy", "AnalysisStatus"}
    if type(item) is not dict or set(item) != expected or item["AnalysisStatus"] != "not_analyzed":
        raise ProtocolError(400, "Invalid metadata-only result")
    path, sha, modified, size, entropy = (item[k] for k in ("FilePath", "Hash", "LastModified", "FileSize", "Entropy"))
    if (not isinstance(path, str) or not 1 <= len(path) <= 1024 or not path.isprintable()
            or "\\" in path or ":" in path or any(p in ("", ".", "..") for p in path.split("/"))):
        raise ProtocolError(400, "Invalid relative file path")
    if not isinstance(sha, str) or not DIGEST.fullmatch(sha):
        raise ProtocolError(400, "Invalid SHA-256")
    if type(size) is not int or not 0 <= size <= 10 * 1024 * 1024:
        raise ProtocolError(400, "Invalid file size")
    if type(entropy) not in (int, float) or not 0 <= entropy <= 8 or not math.isfinite(entropy):
        raise ProtocolError(400, "Invalid entropy")
    try:
        if not isinstance(modified, str) or len(modified) > 40:
            raise ValueError("invalid date")
        when = datetime.fromisoformat(modified.replace("Z", "+00:00"))
        if when.tzinfo is None or when.utcoffset() is None:
            raise ValueError("missing offset")
    except (ValueError, OverflowError):
        raise ProtocolError(400, "Invalid timestamp")
    return path, sha, modified, size, entropy


def initialize(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS native_metadata (
            agent_id TEXT NOT NULL,
            file_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            last_modified TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            entropy REAL NOT NULL,
            analysis_status TEXT NOT NULL CHECK(analysis_status = 'not_analyzed'),
            received_at TEXT NOT NULL,
            PRIMARY KEY (agent_id, file_path, sha256, last_modified)
        )
    """)


def handle(db_path, data, authorization, *, results, credentials=None):
    if type(data) is not dict or set(data) != ({"agent_id", "computer_name", "results"} if results else {"agent_id", "computer_name"}):
        raise ProtocolError(400, "Invalid native request")
    agent_id, computer_name = validate_identity(data, authorization, credentials)
    items = data.get("results", [])
    if type(items) is not list or len(items) > MAX_RESULTS:
        raise ProtocolError(400, "Invalid results batch")
    rows = [result_row(item) for item in items]
    now = datetime.now(timezone.utc).isoformat()
    conn = sqlite3.connect(db_path, timeout=5)
    try:
        with conn:
            initialize(conn)
            for row in rows:
                conn.execute("""
                    INSERT INTO native_metadata
                    (agent_id, file_path, sha256, last_modified, file_size, entropy, analysis_status, received_at)
                    VALUES (?, ?, ?, ?, ?, ?, 'not_analyzed', ?)
                    ON CONFLICT(agent_id, file_path, sha256, last_modified) DO NOTHING
                """, (agent_id, *row, now))
            # Keep existing agent dashboard check-in, without treating metadata
            # records as model predictions or inserting into findings.
            conn.execute("""
                INSERT INTO agents (agent_id, computer_name, last_checkin)
                VALUES (?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                computer_name=excluded.computer_name, last_checkin=excluded.last_checkin
            """, (agent_id, computer_name, datetime.now().isoformat()))
    finally:
        conn.close()
    return {"mode": MODE, "accepted": len(rows)} if results else {"mode": MODE, "checked_in": True}


def count_metadata(conn):
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_metadata'").fetchone():
        return 0
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_content_analysis'").fetchone():
        return conn.execute("""
            SELECT COUNT(*) FROM native_metadata m WHERE NOT EXISTS (
                SELECT 1 FROM native_content_analysis c WHERE
                c.agent_id=m.agent_id AND c.file_path=m.file_path AND
                c.sha256=m.sha256 AND c.last_modified=m.last_modified
            )
        """).fetchone()[0]
    return conn.execute("SELECT COUNT(*) FROM native_metadata").fetchone()[0]
