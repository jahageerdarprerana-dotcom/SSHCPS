"""Application-scoped, authenticated session response for the local demo."""
import hashlib
import json
import re
import secrets
import uuid
from secure_core import get_db

ADMIN_ROLES = ["ADMIN", "SYSTEM_ADMIN"]
DOMAINS = {"shop.local", "bank.local", "college.local", "health.local"}

def migrate(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS session_request_proofs (
            proof_hash TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            application_id INTEGER NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS session_policy_events (
            event_id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            application_id INTEGER NOT NULL,
            source TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            action TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS session_policy_history
        ON session_policy_events(session_id, application_id, created_at)
    """)

def digest(proof):
    return hashlib.sha256(proof.encode()).hexdigest()

def issue_proof(session):
    proof = secrets.token_hex(32)
    with get_db() as conn:
        conn.execute("DELETE FROM session_request_proofs WHERE expires_at <= NOW()")
        conn.execute("""
            INSERT INTO session_request_proofs
            (proof_hash, session_id, application_id, expires_at)
            VALUES (%s, %s, %s, NOW() + INTERVAL '60 seconds')
        """, (digest(proof), str(session["session_id"]), session["application_id"]))
    return proof

def take_proof(conn, proof, aid, sid=None):
    if not isinstance(proof, str) or not re.fullmatch("[a-f0-9]{64}", proof):
        return None
    return conn.execute("""
        DELETE FROM session_request_proofs
        WHERE proof_hash=%s AND application_id=%s AND expires_at > NOW()
          AND (%s::text IS NULL OR session_id=%s)
        RETURNING session_id
    """, (digest(proof), aid, sid, sid)).fetchone()

def consume_proof(session, proof):
    if not proof:
        return False
    with get_db() as conn:
        return take_proof(
            conn, proof,
            session["application_id"],
            str(session["session_id"])
        ) is not None

def audit(conn, aid, sid, event, details):
    conn.execute("""
        INSERT INTO security_audit(application_id, session_id, event_type, details)
        VALUES (%s, %s, %s, %s)
    """, (aid, sid, event, json.dumps(details)))

def transition(conn, aid, sid, action, reason, actor=None):
    rules = {
        "suspend": ("SUSPENDED", "status='ACTIVE'", "NOW() + INTERVAL '2 minutes'", "SESSION_SUSPENDED"),
        "revoke": ("REVOKED", "status IN ('ACTIVE','SUSPENDED')", "NULL", "SESSION_REVOKED"),
        "restore": ("ACTIVE", "status='SUSPENDED'", "NULL", "SESSION_RECOVERED")
    }
    status, condition, until, event = rules[action]
    row = conn.execute(f"""
        UPDATE sessions SET status=%s, suspended_until={until}, reason=%s
        WHERE session_id=%s AND application_id=%s AND {condition}
        AND expires_at > NOW() RETURNING session_id
    """, (status, reason, sid, aid)).fetchone()
    if row:
        audit(conn, aid, sid, event, {"reason": reason, "actor": actor})
    return bool(row)

def violation(conn, aid, sid, source, event_id):
    row = conn.execute("""
        SELECT status FROM sessions WHERE session_id=%s AND application_id=%s
        AND expires_at > NOW() FOR UPDATE
    """, (sid, aid)).fetchone()
    if not row or row["status"] != "ACTIVE":
        return "IGNORED"
    inserted = conn.execute("""
        INSERT INTO session_policy_events(event_id, session_id, application_id, source, action)
        VALUES (%s,%s,%s,%s,'OBSERVED') ON CONFLICT DO NOTHING RETURNING event_id
    """, (event_id, str(sid), aid, source)).fetchone()
    if not inserted:
        return "DUPLICATE"
    counts = conn.execute("""
        SELECT COUNT(*) FILTER (WHERE source='RBAC_DENIED' AND created_at > NOW()-INTERVAL '5 minutes') AS denials,
               COUNT(*) FILTER (WHERE action='SUSPENDED' AND source IN ('OWASP_BLOCK','RBAC_DENIED') AND created_at > NOW()-INTERVAL '15 minutes') AS prior
        FROM session_policy_events WHERE session_id=%s AND application_id=%s
    """, (str(sid), aid)).fetchone()
    result = "OBSERVED"
    if source == "OWASP_BLOCK" or counts["denials"] >= 3:
        action = "revoke" if counts["prior"] else "suspend"
        if transition(conn, aid, sid, action, "Automatic policy: "+source):
            result = "REVOKED" if action == "revoke" else "SUSPENDED"
    conn.execute("UPDATE session_policy_events SET action=%s WHERE event_id=%s", (result, event_id))
    return result

def record_denial(session):
    with get_db() as conn:
        return violation(conn, session["application_id"], session["session_id"],
                         "RBAC_DENIED", "rbac:"+uuid.uuid4().hex)

def verified_waf_block(domain, request_id, proof):
    if domain not in DOMAINS or not proof:
        return "IGNORED"
    with get_db() as conn:
        a = conn.execute("SELECT id FROM applications WHERE domain=%s AND status='ACTIVE'", (domain,)).fetchone()
        if not a:
            return "IGNORED"
        matched = take_proof(conn, proof, a["id"])
        if not matched:
            return "IGNORED"
        return violation(conn, a["id"], matched["session_id"], "OWASP_BLOCK", "waf:"+request_id)
