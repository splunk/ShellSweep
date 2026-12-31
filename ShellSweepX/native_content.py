# SPDX-License-Identifier: Apache-2.0
"""Explicitly opted-in, single candidate content analysis. No execution."""
import base64
import binascii
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
import native_metadata as metadata

MODE = "content-v1"
MAX_CONTENT = 1024 * 1024
MAX_BODY = 2 * 1024 * 1024


def handle(db_path, data, authorization, analyze, *, credentials=None, allowed_agents=None):
    if type(data) is not dict or set(data) != {"agent_id", "computer_name", "results"}:
        raise metadata.ProtocolError(400, "Invalid reviewed-content request")
    agent_id, computer_name = metadata.validate_identity(data, authorization, credentials)
    if allowed_agents is None:
        try:
            allowed_agents = json.loads(os.environ.get("SHELLSWEEP_NATIVE_CONTENT_AGENTS", "[]"))
        except (ValueError, TypeError):
            raise metadata.ProtocolError(503, "Reviewed content not enabled")
    if type(allowed_agents) is not list or agent_id not in allowed_agents:
        raise metadata.ProtocolError(403, "Reviewed content not enabled for this native agent")
    items = data["results"]
    if type(items) is not list or len(items) != 1 or type(items[0]) is not dict:
        raise metadata.ProtocolError(400, "Exactly one reviewed candidate required")
    item = dict(items[0])
    encoded = item.pop("Content", None)
    row = metadata.result_row(item)
    path, digest, modified, size, entropy = row
    if size > MAX_CONTENT or not isinstance(encoded, str) or len(encoded) > 4 * ((MAX_CONTENT + 2) // 3):
        raise metadata.ProtocolError(413, "Reviewed content exceeds size limit")
    try:
        raw = base64.b64decode(encoded, validate=True)
        text = raw.decode("utf-8", errors="strict")
    except (ValueError, UnicodeError, binascii.Error):
        raise metadata.ProtocolError(400, "Invalid reviewed UTF-8 content")
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
        raise metadata.ProtocolError(400, "Content does not match reviewed size and SHA-256")
    key = (agent_id, path, digest, modified)
    conn = sqlite3.connect(db_path, timeout=5)
    try:
        metadata.initialize(conn)
        candidate = conn.execute("""
            SELECT file_size, entropy FROM native_metadata
            WHERE agent_id=? AND file_path=? AND sha256=? AND last_modified=?
        """, key).fetchone()
        if candidate is None or candidate[0] != size or candidate[1] != entropy:
            raise metadata.ProtocolError(409, "Matching metadata candidate not found")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS native_content_analysis (
                agent_id TEXT NOT NULL, file_path TEXT NOT NULL, sha256 TEXT NOT NULL,
                last_modified TEXT NOT NULL, PRIMARY KEY(agent_id,file_path,sha256,last_modified)
            )
        """)
        if conn.execute("SELECT 1 FROM native_content_analysis WHERE agent_id=? AND file_path=? AND sha256=? AND last_modified=?", key).fetchone():
            return {"mode": MODE, "accepted": 1, "sha256": digest, "analysis_status": "analyzed"}
        # Only after auth, server opt-in, metadata match, size, UTF-8 and raw
        # hash checks do existing classification/heuristic/YARA functions run.
        verdict, text_entropy, std_dev, yara_matches = analyze(text)
        now = datetime.now(timezone.utc).isoformat()
        with conn:
            inserted = conn.execute("""
                INSERT INTO native_content_analysis VALUES (?, ?, ?, ?)
                ON CONFLICT(agent_id,file_path,sha256,last_modified) DO NOTHING
            """, key)
            if inserted.rowcount:
                conn.execute("""
                    INSERT INTO findings
                    (sha256,file_name,result,file_size,content,entropy,std_dev,yara_matches,created_at,
                     submitted_timestamp,last_analyzed_timestamp,submitting_agents)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """, (digest,path,verdict,size,text,text_entropy,std_dev,yara_matches,now,now,now,computer_name))
        return {"mode": MODE, "accepted": 1, "sha256": digest, "analysis_status": "analyzed"}
    finally:
        conn.close()
