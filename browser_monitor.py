import os
import secrets
import sqlite3
import hmac
import re

from pathlib import Path
from datetime import datetime, timezone
from flask import Flask, request, jsonify
from dotenv import load_dotenv, set_key
from database_manager import connect as db_connect

BASE = Path(__file__).resolve().parent
ENV = BASE / ".env"
DB = BASE / "sshcps.db"

load_dotenv(ENV)

API_KEY = os.getenv("BROWSER_API_KEY")

if not API_KEY:
    API_KEY = secrets.token_hex(32)
    set_key(str(ENV), "BROWSER_API_KEY", API_KEY)

ENV.chmod(0o600)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8192

def get_db():
    conn = db_connect(DB, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn

with get_db() as conn:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS browser_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            browser TEXT NOT NULL,
            domain TEXT NOT NULL,
            protocol TEXT NOT NULL,
            event_type TEXT NOT NULL,
            decision TEXT NOT NULL,
            explanation TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_browser_events_time
        ON browser_events(timestamp)
    """)

def authorized():
    supplied = request.headers.get("Authorization", "")
    return hmac.compare_digest(
        supplied.encode(),
        ("Bearer " + API_KEY).encode()
    )

@app.route("/api/browser-event", methods=["POST"])
def browser_event():
    if not authorized():
        return jsonify(error="Unauthorized"), 401

    data = request.get_json(silent=True) or {}

    browser = str(data.get("browser", "Chromium"))
    domain = str(data.get("domain", "")).lower()
    protocol = str(data.get("protocol", ""))

    if browser not in ("Chrome", "Opera GX", "Chromium"):
        return jsonify(error="Invalid browser"), 400

    if not re.fullmatch(r"[a-z0-9.:\[\]-]{1,253}", domain):
        return jsonify(error="Invalid domain"), 400

    if protocol not in ("http:", "https:"):
        return jsonify(error="Invalid protocol"), 400


    event_type = str(data.get("event_type", "NAVIGATION"))
    tab_status = str(data.get("tab_status", "UNKNOWN"))

    if event_type not in ("NAVIGATION", "TAB_ACTIVITY", "URL_BLOCKED"):
        return jsonify(error="Invalid event type"), 400

    if tab_status not in ("ACTIVE", "BACKGROUND", "UNKNOWN"):
        return jsonify(error="Invalid tab status"), 400

    try:
        request_count = max(0, min(
            int(data.get("request_count", 0)), 1000000
        ))
    except (ValueError, TypeError):
        return jsonify(error="Invalid request count"), 400

    audible = int(data.get("audible") is True)

    decision = "OBSERVED"
    explanation = "Browser navigation recorded."

    if protocol == "http:":
        decision = "CAUTION"
        explanation = "Website connection uses unencrypted HTTP."

    if domain in (
        "localhost", "127.0.0.1",
        "shop.local", "bank.local", "college.local", "health.local"
    ):
        decision = "LOCAL"
        explanation = "Local demonstration application."

    if event_type == "URL_BLOCKED":
        decision = "BLOCKED"
        explanation = "Browser-reported script-pattern URL blocked by SSHCPS."

    timestamp = datetime.now(timezone.utc).isoformat()

    with get_db() as conn:
        conn.execute("""
            INSERT INTO browser_events
            (timestamp, browser, domain, protocol,
             event_type, decision, explanation,
             tab_status, request_count, audible)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            timestamp, browser, domain, protocol,
            event_type, decision, explanation,
            tab_status, request_count, audible
        ))

    print(
        f"[{browser}] {domain} | {event_type} | "
        f"{tab_status} | Requests: {request_count} | "
        f"Audio: {bool(audible)} | {decision}",
        flush=True
    )

    # URL GUARD RESPONSE
    if event_type == "URL_BLOCKED" and domain in (
        "example.com", "example.local"
    ):
        from browser_response_engine import restrict_domain
        restrict_domain(
            browser,
            domain,
            "Browser-reported URL security rule match"
        )

    return jsonify(
        status="RECORDED",
        decision=decision,
        explanation=explanation
    )

@app.route("/api/browser-events")
def browser_events():
    if not authorized():
        return jsonify(error="Unauthorized"), 401

    with get_db() as conn:
        rows = conn.execute("""
            SELECT * FROM browser_events
            ORDER BY id DESC LIMIT 100
        """).fetchall()

    return jsonify([dict(row) for row in rows])


@app.route("/api/browser-restrictions")
def browser_restrictions():
    if not authorized():
        return jsonify(error="Unauthorized"), 401

    browser = request.args.get("browser", "")

    if browser not in ("Chrome", "Opera GX", "Chromium"):
        return jsonify(error="Invalid browser"), 400

    now = datetime.now(timezone.utc).isoformat()

    with get_db() as conn:
        rows = conn.execute("""
            SELECT id, domain, reason, expires_at
            FROM browser_restrictions
            WHERE browser = ?
              AND status = 'ACTIVE'
              AND expires_at > ?
              AND domain IN (
                  'shop.local',
                  'bank.local',
                  'college.local', 'health.local', 'example.com', 'example.local'
              )
        """, (browser, now)).fetchall()

    return jsonify([dict(row) for row in rows])


@app.route("/api/browser-response-ack", methods=["POST"])
def browser_response_ack():
    if not authorized():
        return jsonify(error="Unauthorized"), 401

    data = request.get_json(silent=True) or {}

    browser = data.get("browser")
    domain = data.get("domain")
    action = data.get("action")

    if browser not in ("Chrome", "Opera GX", "Chromium"):
        return jsonify(error="Invalid browser"), 400

    if domain not in (
        "shop.local", "bank.local", "college.local", "health.local",
        "example.com", "example.local"
    ):
        return jsonify(error="Invalid domain"), 400

    if action not in (
        "BLOCK_APPLIED", "BLOCK_REMOVED"
    ):
        return jsonify(error="Invalid action"), 400

    timestamp = datetime.now(timezone.utc).isoformat()

    with get_db() as conn:
        conn.execute("""
            INSERT INTO browser_response_audit
            (timestamp, browser, domain,
             action, reason, status)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            timestamp, browser, domain,
            action,
            "Browser extension acknowledgement",
            "CLIENT_REPORTED"
        ))

    print(
        f"[RESPONSE] {browser} | {domain} | {action}",
        flush=True
    )

    return jsonify(status="ACKNOWLEDGED")


@app.route("/api/browser-threat-correlation", methods=["POST"])
def browser_threat_correlation():
    if not authorized():
        return jsonify(error="Unauthorized"), 401

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify(error="Invalid JSON"), 400

    browser = data.get("browser")
    domain = data.get("domain")
    request_id = data.get("request_id")
    status_code = data.get("status_code")

    if browser not in ("Chrome", "Opera GX", "Chromium"):
        return jsonify(error="Invalid browser"), 400

    if domain not in (
        "shop.local", "bank.local", "college.local", "health.local"
    ):
        return jsonify(error="Unregistered application"), 400

    if not isinstance(request_id, str):
        return jsonify(error="Invalid request ID"), 400

    if not re.fullmatch(r"[a-f0-9]{32}", request_id):
        return jsonify(error="Invalid request ID"), 400

    if status_code != 403:
        return jsonify(error="Invalid status code"), 400

    now = datetime.now(timezone.utc).isoformat()

    with get_db() as conn:
        result = conn.execute("""
            INSERT OR IGNORE INTO browser_threat_correlations
            (timestamp, browser, domain, request_id,
             status_code, verification_status, response_status)
            VALUES (?, ?, ?, ?, ?, 'PENDING', 'PENDING')
        """, (
            now, browser, domain, request_id, status_code
        ))

        inserted = result.rowcount == 1

    if not inserted:
        return jsonify(status="ALREADY_RECORDED"), 200

    print("[THREAT CORRELATION]", browser, domain, request_id)

    return jsonify(
        status="PENDING_VERIFICATION",
        request_id=request_id
    ), 202


@app.route("/api/health")
def health():
    return jsonify(
        service="SSHCPS Browser Monitor",
        status="ONLINE"
    )

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5003, debug=False)
