from flask import Flask, jsonify, render_template_string, request
import re
import sqlite3
import subprocess
import sys
from database_manager import connect as db_connect

app = Flask(__name__)

@app.before_request
def local_dashboard_only():
    if request.remote_addr not in ("127.0.0.1", "::1") or request.host.split(":")[0] not in ("localhost", "127.0.0.1"):
        return jsonify(error="Local dashboard only"), 403
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("Origin")
        if origin and origin != request.host_url.rstrip("/"):
            return jsonify(error="Invalid origin"), 403


def plain_explanation(row, browser=False):
    raw = row.get("explanation") or ""
    decision = row.get("decision")

    if decision == "LEARNING":
        return raw

    names = {
        "request_count": "number of network requests",
        "active_tab": "tab activity",
        "audio_activity": "audio playback",
        "total_requests": "total web requests",
        "get_requests": "GET requests",
        "post_requests": "POST requests",
        "failed_requests": "failed requests",
        "unique_endpoints": "number of different endpoints",
        "threat_count": "security alert count",
        "high_severity_threats": "high-severity alert count"
    }

    alert_match = re.search(
        r"confirmed_security_threats:\s*(\d+)", raw
    )

    alerts = int(alert_match.group(1)) if alert_match else None

    if browser:
        subject = "this browser activity"
    else:
        subject = "this 10-second window"

    if decision == "ANOMALY":
        lead = f"SSHCPS flagged {subject} as unusual."
    elif decision == "NORMAL":
        lead = f"SSHCPS classified {subject} as normal."
    else:
        return raw

    if alerts is not None and not browser:
        label = "security alert" if alerts == 1 else "security alerts"
        lead += f" It contained {alerts} {label}."

    factors = re.findall(
        r"([a-z_]+):\s*([+-]?[0-9.]+)", raw
    )

    negative = []
    positive = []

    for name, value in factors:
        if name not in names:
            continue

        try:
            number = float(value)
        except ValueError:
            continue

        if number < 0:
            negative.append(names[name])
        elif number > 0:
            positive.append(names[name])

    score = (
        "model path-length estimate"
        if browser else "model normality score"
    )

    if negative:
        lead += (
            " Factors lowering the " + score + ": "
            + ", ".join(negative) + "."
        )

    if positive:
        lead += (
            " Factors raising the " + score + ": "
            + ", ".join(positive) + "."
        )

    if alerts and not browser:
        lead += (
            " The security policy can flag activity based "
            "on recorded threats independently of the AI model."
        )

    lead += (
        " SHAP contributions are not attack probabilities "
        "or independent proof of an attack."
    )

    return lead + " | Technical details: " + raw


@app.get("/api/session-security")
def session_security():
    try:
        from secure_core import get_db
        with get_db() as conn:
            rows = conn.execute("""
                SELECT a.domain, s.status, COUNT(*) AS total
                FROM sessions s JOIN applications a ON a.id=s.application_id
                GROUP BY a.domain, s.status ORDER BY a.domain, s.status
            """).fetchall()
        return jsonify(rows)
    except Exception:
        return jsonify(error="Session database unavailable"), 503

@app.get("/api/session-policy-audit")
def session_policy_audit():
    try:
        from secure_core import get_db
        with get_db() as conn:
            rows = conn.execute("""
                SELECT p.created_at AS timestamp, a.domain, p.source, p.action
                FROM session_policy_events p JOIN applications a ON a.id=p.application_id
                ORDER BY p.created_at DESC LIMIT 100
            """).fetchall()
        return jsonify(rows)
    except Exception:
        return jsonify(error="Session database unavailable"), 503


DB_NAME = "/home/varun/SSHCPS/sshcps.db"
simulation_process = None


def get_data(query):
    with db_connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(query).fetchall()
    return [dict(row) for row in rows]



@app.route("/api/health")
def application_health():
    return jsonify({
        "status": "ONLINE",
        "service": "SSHCPS Dashboard"
    })


import threading as _counter_threading
import time as _counter_time

_packet_count_lock = _counter_threading.Lock()
_packet_count_cache = {
    "value": None,
    "updated": 0.0
}

def get_cached_packet_count(cursor):
    with _packet_count_lock:
        now = _counter_time.monotonic()

        if (
            _packet_count_cache["value"] is None
            or now - _packet_count_cache["updated"] >= 5
        ):
            value = cursor.execute(
                "SELECT packet_count FROM sshcps_packet_counter WHERE id=1"
            ).fetchone()[0]

            _packet_count_cache["value"] = value
            _packet_count_cache["updated"] = (
                _counter_time.monotonic()
            )

        return max(0, _packet_count_cache["value"])

@app.route("/api/summary")
def summary():
    with db_connect(DB_NAME) as conn:
        cursor = conn.cursor()

        packets = get_cached_packet_count(cursor)

        traffic = cursor.execute(
            "SELECT COUNT(*) FROM security_events WHERE event_type='TRAFFIC'"
        ).fetchone()[0]

        threats = cursor.execute(
            "SELECT COUNT(*) FROM security_events WHERE event_type='THREAT'"
        ).fetchone()[0]

        rate_limit_blocks = cursor.execute(
            "SELECT COUNT(*) FROM security_events WHERE event_type='THREAT' AND status_code=429"
        ).fetchone()[0]

        anomalies = cursor.execute(
            "SELECT COUNT(*) FROM ai_analysis WHERE decision='ANOMALY'"
        ).fetchone()[0]

        simulations = cursor.execute(
            "SELECT COUNT(*) FROM attack_simulations"
        ).fetchone()[0]

        blocked = cursor.execute(
            "SELECT COUNT(*) FROM attack_simulations WHERE result='BLOCKED'"
        ).fetchone()[0]


        rejected = cursor.execute(
            "SELECT COUNT(*) FROM attack_simulations WHERE result='REJECTED'"
        ).fetchone()[0]

        allowed = cursor.execute(
            "SELECT COUNT(*) FROM attack_simulations WHERE result='ALLOWED'"
        ).fetchone()[0]

        malicious = cursor.execute(
            "SELECT COUNT(*) FROM attack_simulations WHERE LOWER(attack_name) NOT LIKE 'normal%'"
        ).fetchone()[0]

        prevented = cursor.execute(
            "SELECT COUNT(*) FROM attack_simulations WHERE LOWER(attack_name) NOT LIKE 'normal%' AND result IN ('BLOCKED','REJECTED')"
        ).fetchone()[0]

    return jsonify({
        "allowed": allowed,
        "rejected": rejected,
        "malicious": malicious,
        "prevented": prevented,
        "prevention_rate": round(prevented * 100 / malicious, 1) if malicious else None,
        "packets": packets,
        "traffic": traffic,
        "threats": threats,
        "rate_limit_blocks": rate_limit_blocks,
        "anomalies": anomalies,
        "simulations": simulations,
        "blocked": blocked,
        "block_rate": round((blocked / simulations) * 100, 1) if simulations else 0
    })

@app.route("/api/rate-limit-blocks")
def rate_limit_blocks():
    return jsonify(get_data("""
        SELECT timestamp, source_ip, method, endpoint, status_code, severity
        FROM security_events
        WHERE event_type = 'THREAT' AND status_code = 429
        ORDER BY id DESC LIMIT 50
    """))

@app.route("/api/packets")
def packets():
    return jsonify(get_data("""
        SELECT id, timestamp, source_ip, destination_ip,
               source_port, destination_port, protocol,
               packet_size, tcp_flags
        FROM security_events
        WHERE event_type = 'PACKET'
          AND (source_ip = '192.168.0.104'
               OR destination_ip = '192.168.0.104'
               OR source_ip = '127.0.0.1'
               OR destination_ip = '127.0.0.1'
               OR source_ip = '172.19.70.115'
               OR destination_ip = '172.19.70.115')
        ORDER BY id DESC LIMIT 500
    """))


@app.route("/api/traffic")
def traffic():
    return jsonify(get_data("""
        SELECT id, timestamp, source_ip, method,
               endpoint, status_code
        FROM security_events
        WHERE event_type = 'TRAFFIC'
        ORDER BY id DESC LIMIT 100
    """))


@app.route("/api/threats")
def threats():
    return jsonify(get_data("""
        SELECT id, timestamp, source_ip, method,
               endpoint, rule_id, threat_message, severity
        FROM security_events
        WHERE event_type = 'THREAT'
        ORDER BY id DESC LIMIT 100
    """))
@app.route("/api/response-summary")
def response_summary():
    with db_connect(DB_NAME) as conn:
        cursor = conn.cursor()

        successful = cursor.execute(
            "SELECT COUNT(*) FROM response_actions WHERE status = 'BLOCKED'"
        ).fetchone()[0]

        pending = cursor.execute(
            "SELECT COUNT(*) FROM response_actions WHERE status = 'PENDING_RELOAD'"
        ).fetchone()[0]

        excluded = cursor.execute("""
            SELECT COUNT(*) FROM response_actions
            WHERE action IN ('LOCAL_OR_PRIVATE_IP_EXCLUDED', 'INVALID_IP_EXCLUDED')
        """).fetchone()[0]

    return jsonify({
        "successful_blocks": successful,
        "pending_actions": pending,
        "excluded_ips": excluded
    })


@app.route("/api/responses")
def responses():
    with db_connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        rows = cursor.execute("""
            SELECT timestamp, source_ip, rule_id,
                   threat_message, action, status
            FROM response_actions
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

    return jsonify([dict(row) for row in rows])
@app.route("/api/notifications")
def notifications():
    return jsonify(get_data("""
        SELECT id, timestamp, source_ip, notification_type,
               message, severity, is_read
        FROM security_notifications
        ORDER BY id DESC
        LIMIT 100
    """))


@app.route("/api/response-audit")
def response_audit():
    return jsonify(get_data("""
        SELECT timestamp, source_ip, event, details
        FROM response_audit
        ORDER BY id DESC
        LIMIT 100
    """))


@app.route("/api/response-audit/export")
def export_response_audit():
    import csv
    import io
    from flask import Response

    rows = get_data("""
        SELECT timestamp, source_ip, event, details
        FROM response_audit
        ORDER BY id DESC
    """)

    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=["timestamp", "source_ip", "event", "details"]
    )
    writer.writeheader()
    writer.writerows(rows)

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=sshcps_response_audit.csv"}
    )


@app.route("/api/active-blocks")
def active_blocks():
    return jsonify(get_data("""
        SELECT ip, blocked_at, expires_at, reason
        FROM ip_blocks
        WHERE datetime(replace(expires_at, 'T', ' ')) > datetime('now', 'localtime')
        ORDER BY blocked_at DESC
    """))


@app.route("/api/attacks/export")
def export_attacks():
    import csv
    import io
    from flask import Response

    rows = get_data("""
        SELECT timestamp, attack_name, target, http_status, result
        FROM attack_simulations
        ORDER BY id DESC
    """)

    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=["timestamp", "attack_name", "target", "http_status", "result"]
    )
    writer.writeheader()
    writer.writerows(rows)

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=sshcps_attack_report.csv"}
    )


@app.route("/api/top-threat-ips")
def top_threat_ips():
    with db_connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT source_ip, COUNT(*) AS threat_count,
                   MAX(timestamp) AS last_seen
            FROM security_events
            WHERE event_type = 'THREAT'
            GROUP BY source_ip
            ORDER BY threat_count DESC
            LIMIT 10
        """).fetchall()

    return jsonify([dict(row) for row in rows])


@app.route("/api/recent-events")
def recent_events():
    with db_connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT timestamp, event_type, source_ip,
                   endpoint, threat_message, severity
            FROM security_events
            ORDER BY id DESC
            LIMIT 20
        """).fetchall()

    return jsonify([dict(row) for row in rows])


@app.route("/api/severity-summary")
def severity_summary():
    with db_connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT UPPER(COALESCE(severity, 'UNKNOWN')) AS severity,
                   COUNT(*) AS total
            FROM security_events
            WHERE event_type = 'THREAT'
            GROUP BY UPPER(COALESCE(severity, 'UNKNOWN'))
        """).fetchall()

    return jsonify({row["severity"]: row["total"] for row in rows})


@app.route("/api/security-report")
def security_report():
    with db_connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT result, COUNT(*) AS total
            FROM attack_simulations
            GROUP BY result
        """).fetchall()

    return jsonify({row["result"]: row["total"] for row in rows})


@app.route("/api/attacks")
def attack_results():
    return jsonify(get_data("""
        SELECT timestamp, attack_name, target,
               http_status, result
        FROM attack_simulations
        ORDER BY id DESC
        LIMIT 100
    """))
@app.route("/api/ai")
def ai_results():
    rows = get_data("""
        SELECT timestamp, source_ip, anomaly_score,
               decision, explanation
        FROM ai_analysis
        ORDER BY id DESC
        LIMIT 100
    """)
    for row in rows:
        row["explanation"] = plain_explanation(row)
    return jsonify(rows)

@app.route("/api/run-simulation", methods=["POST"])
def run_simulation():
    global simulation_process

    if request.remote_addr not in ("127.0.0.1", "::1"):
        return jsonify({"status": "error",
                        "message": "Local access only"}), 403

    if simulation_process is not None and simulation_process.poll() is None:
        return jsonify({"status": "running",
                        "message": "A simulation is already running"}), 409

    try:
        simulation_process = subprocess.Popen(
            [sys.executable, "/home/varun/SSHCPS/attack_simulator.py"],
            cwd="/home/varun/SSHCPS",
            start_new_session=True
        )
        return jsonify({"status": "started",
                        "message": "Attack simulation started"})
    except Exception as error:
        return jsonify({"status": "error", "message": str(error)}), 500





@app.route("/api/browser-active-restrictions")
def browser_active_restrictions():
    from datetime import datetime, timezone
    with db_connect("sshcps.db", timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT browser, domain, reason, created_at,
                   expires_at, status
            FROM browser_restrictions
            WHERE status = 'ACTIVE' AND expires_at > ?
            ORDER BY id DESC
        """, (datetime.now(timezone.utc).isoformat(),)).fetchall()
        return jsonify([dict(row) for row in rows])


@app.route("/api/browser-response-audit")
def browser_response_audit():
    with db_connect("sshcps.db", timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT timestamp, browser, domain,
                   action, reason, status
            FROM browser_response_audit
            ORDER BY id DESC LIMIT 100
        """).fetchall()
        return jsonify([dict(row) for row in rows])



@app.route("/api/browser-verified-threats")
def browser_verified_threats():
    with db_connect("sshcps.db") as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT timestamp, browser, domain,
                   request_id, status_code,
                   verification_status,
                   verified_at, response_status
            FROM browser_threat_correlations
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

        return jsonify([dict(row) for row in rows])


@app.route("/api/browser-recovery")
def browser_recovery():
    with db_connect("sshcps.db", timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT timestamp, browser, domain,
                   action, reason, status
            FROM browser_response_audit
            WHERE action IN ('AUTOMATIC_RECOVERY', 'BLOCK_REMOVED')
            ORDER BY id DESC LIMIT 100
        """).fetchall()
        return jsonify([dict(row) for row in rows])

@app.route("/api/browser-ai")
def browser_ai():
    conn = db_connect(DB_NAME, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("""
            SELECT timestamp, browser, domain,
                   request_count, anomaly_score,
                   decision, explanation, model_status
            FROM browser_ai_analysis
            ORDER BY id DESC LIMIT 100
        """).fetchall()
        result = [dict(row) for row in rows]
        for row in result:
            row["explanation"] = plain_explanation(row, browser=True)
        return jsonify(result)
    finally:
        conn.close()

@app.route("/api/browser-events")
def browser_events():
    conn = db_connect(DB_NAME, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("""
            SELECT timestamp, browser, domain, protocol,
                   event_type, tab_status, request_count,
                   audible, decision, explanation
            FROM browser_events
            ORDER BY id DESC LIMIT 100
        """).fetchall()
        return jsonify([dict(row) for row in rows])
    finally:
        conn.close()








@app.get("/api/application-reachability")
def application_reachability():
    import http.client
    from concurrent.futures import ThreadPoolExecutor
    hosts = ("localhost", "shop.local", "bank.local", "college.local", "health.local")
    def check(host):
        conn = http.client.HTTPConnection("127.0.0.1", 80, timeout=2)
        try:
            conn.request("GET", "/", headers={"Host": host})
            response = conn.getresponse()
            return {"host": host, "status": response.status}
        except OSError:
            return {"host": host, "status": None}
        except http.client.HTTPException:
            return {"host": host, "status": None}
        finally:
            conn.close()
    with ThreadPoolExecutor(max_workers=4) as pool:
        return jsonify(list(pool.map(check, hosts)))



@app.get("/api/postgresql-explorer")
def postgresql_explorer():
    from secure_core import get_db

    allowed = {
        "applications": "id, name, domain, status",
        "users": "id, username, created_at",
        "user_roles": "user_id, application_id, role",
        "sessions": """
            user_id, application_id, status,
            created_at, expires_at, suspended_until
        """,
        "secure_records": """
            id, application_id, user_id,
            LEFT(encode(encrypted_data, 'escape'), 100)
                AS ciphertext_preview,
            octet_length(encrypted_data) AS encrypted_bytes,
            created_at
        """,
        "security_audit": """
            id, application_id, event_type, created_at
        """,
        "session_policy_events": """
            application_id, source, action, created_at
        """,
        "session_request_proofs": """
            application_id, expires_at
        """
    }

    table = request.args.get("table", "applications")

    if table not in allowed:
        return jsonify(error="Invalid table"), 400

    try:
        with get_db() as conn:
            conn.execute("SET TRANSACTION READ ONLY")
            conn.execute("SET LOCAL statement_timeout = '5s'")

            info = conn.execute("""
                SELECT current_database() AS database,
                       current_setting('server_version') AS version
            """).fetchone()

            tables = []

            for name in allowed:
                count = conn.execute(
                    f"SELECT COUNT(*) AS total FROM public.{name}"
                ).fetchone()

                tables.append({
                    "name": name,
                    "records": count["total"]
                })

            schema = conn.execute("""
                SELECT column_name, data_type
                FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = %s
                ORDER BY ordinal_position
            """, (table,)).fetchall()

            cursor = conn.execute(
                f"SELECT {allowed[table]} "
                f"FROM public.{table} LIMIT 100"
            )

            columns = [c.name for c in cursor.description]
            rows = cursor.fetchall()

        return jsonify({
            "status": "CONNECTED",
            "database": info["database"],
            "version": info["version"],
            "tables": tables,
            "selected_table": table,
            "schema": schema,
            "columns": columns,
            "rows": rows
        })

    except Exception:
        app.logger.exception("PostgreSQL explorer failed")
        return jsonify(
            error="PostgreSQL database unavailable"
        ), 503


@app.route("/")
def dashboard():
    return render_template_string("""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>SSHCPS | Security Operations</title><style>*{box-sizing:border-box} :root{color-scheme:dark;--bg:#141414;--panel:#1d1d1d;--line:#383838;--muted:#a5a5a5;--accent:#d5d5d5} body{margin:0;background:var(--bg);color:#ededed;font:14px/1.55 "Segoe UI",system-ui,sans-serif} aside{position:fixed;inset:0 auto 0 0;width:252px;background:#191919;border-right:1px solid var(--line);padding:28px 16px;overflow:auto} .brand{font-size:25px;font-weight:750;letter-spacing:1.5px;color:#f5f5f5;display:flex;align-items:center;gap:10px} .brand svg{width:28px;height:28px;stroke:#ddd;fill:none;stroke-width:1.6} .sub,.note{color:var(--muted);font-size:12px} aside>.sub{letter-spacing:1px;font-size:10px;margin-top:5px} nav{display:grid;gap:4px;margin-top:32px} nav button{display:flex;align-items:center;gap:11px;background:transparent;color:#bcbcbc;text-align:left;border:1px solid transparent;padding:12px 10px;border-radius:5px;font-weight:500;line-height:1.35} nav button svg{width:18px;height:18px;flex:none;fill:none;stroke:currentColor;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round} nav button[aria-current=true]{background:#303030;color:#fff;border-color:#414141;box-shadow:inset 3px 0 #dedede} aside>p{border-top:1px solid var(--line);padding-top:18px;margin-top:30px} main{margin-left:252px;padding:30px 34px;min-width:0;max-width:1900px} header{display:flex;justify-content:space-between;align-items:center;gap:20px;border-bottom:1px solid var(--line);padding-bottom:24px;margin-bottom:24px} header>div:last-child{text-align:right} h1{font-size:30px;margin:5px 0;font-weight:650;letter-spacing:-.8px} h2{font-size:17px;margin:0 0 16px;color:#efefef;font-weight:650} .panel{background:var(--panel);border:1px solid var(--line);border-radius:7px;padding:22px;margin-bottom:18px;min-width:0} .summary-cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px;margin:12px 0} .summary-card{background:#242424;border:1px solid #3b3b3b;border-radius:5px;padding:17px;min-width:0} .summary-card h3{font-size:12px;color:#bcbcbc;margin:0;font-weight:500} .summary-card p{font-size:clamp(19px,2vw,29px);font-weight:650;margin:9px 0 0;color:#f3f3f3;font-variant-numeric:tabular-nums;overflow-wrap:anywhere} #total-threats,#total-anomalies{color:#e5a0a0} .table-wrap{overflow:auto;max-height:58vh;border:1px solid var(--line);border-radius:5px;margin-top:12px;scrollbar-color:#555 #202020} table{width:100%;border-collapse:separate;border-spacing:0;text-align:left} th,td{padding:12px 14px;border-bottom:1px solid #333;vertical-align:top;font-size:12px;overflow-wrap:anywhere} th{position:sticky;top:0;background:#303030;color:#d0d0d0;z-index:1;white-space:nowrap;font-size:11px;letter-spacing:.4px;font-weight:650} tr:nth-child(even){background:#232323} tr:hover{background:#2c2c2c} td:first-child{min-width:145px} td:has(details){min-width:330px} details{color:#dedede} details div{color:#bcbcbc} button,.download{cursor:pointer;font:inherit;border:1px solid #555;border-radius:5px;background:#353535;color:#f1f1f1;padding:9px 15px;font-weight:600;text-decoration:none;display:inline-block} button:hover,.download:hover{background:#454545} button:focus-visible,a:focus-visible{outline:2px solid #ddd;outline-offset:2px} [hidden]{display:none!important} canvas{max-width:100%;height:auto;margin-top:15px} .status{color:var(--muted);font-size:12px} .status.ok{color:#91c5a4} .status.bad{color:#e5a0a0} .status.ok:before,.status.bad:before{content:"● ";} .workspace{min-width:0} .tag{display:inline-block;padding:2px 7px;border-radius:4px;font-size:11px;font-weight:600;white-space:nowrap;background:#333;color:#ddd} .tag.good{background:#23382b;color:#a5d4b4} .tag.bad{background:#402929;color:#efaaaa} .tag.warn{background:#403723;color:#e6c68b} .empty{color:#aaa;padding:20px;text-align:center} @media(max-width:1000px){aside{width:215px}main{margin-left:215px;padding:22px}} @media(max-width:760px){aside{position:static;width:100%;padding:16px}nav{grid-template-columns:repeat(2,1fr);margin-top:14px}main{margin:0;padding:16px}header{flex-wrap:wrap}header>div:last-child{text-align:left}.panel{padding:14px}}
/* SSHCPS Enterprise Theme */
:root {
    color-scheme: light;
    --bg: #F1F5F9;
    --panel: #FFFFFF;
    --line: #E2E8F0;
    --muted: #64748B;
    --accent: #2563EB;
}

body {
    background: var(--bg);
    color: #1E293B;
    font-family: "Segoe UI", Arial, sans-serif;
}

aside {
    background: #0F172A;
    border-right: 1px solid #1E293B;
    padding: 28px 16px;
}

.brand {
    color: #FFFFFF;
    letter-spacing: 1px;
}

.brand svg {
    stroke: #38BDF8;
}

aside .sub, aside .note, aside p {
    color: #94A3B8;
}

nav button {
    color: #CBD5E1;
    background: transparent;
    border-color: transparent;
    border-radius: 7px;
}

nav button:hover {
    background: #1E293B;
    color: #FFFFFF;
}

nav button[aria-current=true] {
    background: #1E3A5F;
    color: #FFFFFF;
    border-color: #334155;
    box-shadow: inset 3px 0 #38BDF8;
}

main {
    padding: 30px 34px;
}

header {
    border-color: #CBD5E1;
}

h1 {
    color: #0F172A;
    font-weight: 700;
}

h2 {
    color: #1E293B;
    font-weight: 650;
}

.panel {
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 12px;
    box-shadow: 0 2px 8px rgba(15,23,42,.045);
}

.summary-card {
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-top: 3px solid #2563EB;
    border-radius: 9px;
    box-shadow: 0 2px 5px rgba(15,23,42,.04);
}

.summary-card h3 {
    color: #64748B;
    font-weight: 600;
}

.summary-card p {
    color: #0F172A;
    font-weight: 700;
}

#total-threats, #total-anomalies {
    color: #DC2626;
}

.table-wrap {
    border-color: #E2E8F0;
    border-radius: 8px;
    scrollbar-color: #94A3B8 #F1F5F9;
}

table {
    background: #FFFFFF;
    color: #334155;
}

th {
    background: #E8EFF8;
    color: #334155;
    border-color: #CBD5E1;
}

td {
    border-color: #E2E8F0;
}

tr:nth-child(even) {
    background: #F8FAFC;
}

tr:hover {
    background: #EFF6FF;
}

details {
    color: #1E293B;
}

details div {
    color: #475569;
}

button, .download {
    background: #2563EB;
    border: 1px solid #2563EB;
    color: #FFFFFF;
    border-radius: 7px;
}

button:hover, .download:hover {
    background: #1D4ED8;
}

button:focus-visible, a:focus-visible {
    outline: 2px solid #38BDF8;
    outline-offset: 2px;
}

input, select, textarea {
    background: #FFFFFF;
    color: #1E293B;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    padding: 8px;
}

.status {
    color: #64748B;
}

.status.ok {
    color: #059669;
}

.status.bad {
    color: #DC2626;
}

.tag {
    background: #E2E8F0;
    color: #334155;
    border-radius: 5px;
}

.tag.good {
    background: #D1FAE5;
    color: #047857;
}

.tag.bad {
    background: #FEE2E2;
    color: #B91C1C;
}

.tag.warn {
    background: #FEF3C7;
    color: #92400E;
}

.empty {
    color: #64748B;
}

@media(max-width:760px) {
    main { padding: 16px; }
}
</style>


</head><body><aside><div class="brand"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 3 6v6c0 5 5 8 9 10 4-2 9-5 9-10V6zM7 12l3 3 7-7"/></svg>SSHCPS</div><div class="sub">SELF-X SECURITY PLATFORM</div><nav aria-label="Security workspaces"><button type="button" data-page="overview" aria-current="false"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/></svg>Overview</button><button type="button" data-page="traffic" aria-current="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12h5l3-8 4 16 3-8h5"/></svg>Live Monitoring</button><button type="button" data-page="threats" aria-current="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 3 7v5c0 5 5 8 9 10 4-2 9-5 9-10V7zM12 8v5m0 4h.01"/></svg>Threat Intelligence</button><button type="button" data-page="web-ai" aria-current="false"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v6m0 8v6M2 12h6m8 0h6"/></svg>Explainable AI</button><button type="button" data-page="response" aria-current="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m13 2-9 12h7l-1 8 10-13h-7z"/></svg>Automated Response</button><button type="button" data-page="recovery" aria-current="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12a9 9 0 1 1 3 7M3 5v7h7"/></svg>Self-Healing</button><button type="button" data-page="apps" aria-current="false"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18"/></svg>Protected Applications</button><button type="button" data-page="sessions" aria-current="false"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21v-3a8 8 0 0 1 16 0v3"/></svg>Access & Sessions</button><button type="button" data-page="reports" aria-current="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 3h10l4 4v14H5zM9 12h6m-6 4h6"/></svg>Security Testing & Reports</button>
<button type="button" data-page="postgresql"
        aria-current="false">
    <svg viewBox="0 0 24 24" aria-hidden="true">
        <ellipse cx="12" cy="5" rx="8" ry="3"/>
        <path d="M4 5v14c0 4 16 4 16 0V5"/>
        <path d="M4 12c0 4 16 4 16 0"/>
    </svg>
    PostgreSQL Database
</button>
</nav><p class="sub">Local security console · v4</p></aside><main><header><div><div class="sub">SECURITY OPERATIONS CENTER · IST</div><h1 id="page-title">Overview</h1><div class="sub">SELF-X-Based Secure Human-Cyber-Physical System</div></div><div><div id="refresh-health" class="status">Waiting for summary</div><div class="sub">Refresh: 15–30 sec · IST</div></div></header><section id="page-overview" class="workspace"><article class="panel"><h2>System Overview</h2><div class="summary-cards">
<div class="summary-card">
<h3>Packets Since Counter Reset</h3>
<p id="total-packets">0</p>
</div>
<div class="summary-card">
<h3>HTTP Requests</h3>
<p id="total-traffic">0</p>
</div>
<div class="summary-card">
<h3>Security Alerts</h3>
<p id="total-threats">0</p>
</div>
<div class="summary-card">
<h3>AI Anomalies</h3>
<p id="total-anomalies">0</p>
</div>
<div class="summary-card">
<h3>Rate-Limit Blocks</h3>
<p id="rate-limit-blocks">0</p>
</div>
</div><p class="note">Live security monitoring | Summary refreshes every 30 seconds; packet count cached for 5 seconds. Legacy timestamps without offsets are assumed to be IST.</p></article><article class="panel"><h2>Recent Security Activity</h2><div class="table-wrap"><table id="recent-events"></table></div></article></section><section id="page-traffic" class="workspace" hidden><article class="panel"><h2>Network Packets</h2><div class="table-wrap"><table id="packets"></table></div></article><article class="panel"><h2>HTTP / API Traffic</h2><div class="table-wrap"><table id="traffic"></table></div></article><article class="panel"><h2>Live Browser Security Monitoring</h2><div class="table-wrap"><table id="browser-events"></table></div></article></section><section id="page-threats" class="workspace" hidden><article class="panel"><h2>Security Threats</h2><div class="table-wrap"><table id="threats"></table></div></article><article class="panel"><h2>Threat Severity Summary</h2><div class="table-wrap"><table id="severity-summary"></table></div></article><article class="panel"><h2>Top Threat Sources</h2><div class="table-wrap"><table id="top-threat-ips"></table></div></article><article class="panel"><h2>Security Notifications</h2><div class="table-wrap"><table id="notifications"></table></div></article><article class="panel"><h2>Verified Browser Threats & Automated Response</h2><div class="table-wrap"><table id="browser-verified-threats"></table></div></article></section><section id="page-web-ai" class="workspace" hidden>
<article class="panel"><h2>AI Anomaly Detection</h2><div class="table-wrap"><table id="ai"></table></div></article><article class="panel"><h2>Browser AI Anomaly Detection & SHAP</h2><p class="note">
Isolation Forest | Behavioural Baseline |
Explainable AI | Live Analysis
</p><div class="table-wrap"><table id="browser-ai"></table></div></article></section><section id="page-response" class="workspace" hidden><article class="panel"><h2>Automated Response Actions</h2><div class="summary-cards">
<div class="summary-card"><h3>Successful Blocks</h3><p id="successful-blocks">0</p></div>
<div class="summary-card"><h3>Pending Actions</h3><p id="pending-actions">0</p></div>
<div class="summary-card"><h3>IP Exclusion Events</h3><p id="excluded-ips">0</p></div>
</div><div class="table-wrap"><table id="responses"></table></div></article><article class="panel"><h2>Active Automatically Blocked IPs</h2><div class="table-wrap"><table id="active-blocks"></table></div></article><article class="panel"><h2>Recent Rate-Limit Blocks</h2><div class="table-wrap"><table id="rate-limit-events"></table></div></article><article class="panel"><h2>Active Browser Restrictions</h2><div class="table-wrap"><table id="browser-restrictions"></table></div></article><article class="panel"><h2>Browser Automated Response Actions</h2><div class="table-wrap"><table id="browser-response-audit"></table></div></article></section><section id="page-recovery" class="workspace" hidden><article class="panel"><h2>Automatic Self-Healing History</h2><div class="table-wrap"><table id="browser-recovery"></table></div></article><article class="panel"><h2>Automatic Session Response Audit</h2><div class="table-wrap"><table id="session-policy-audit"></table></div></article></section><section id="page-apps" class="workspace" hidden><article class="panel"><h2>Protected Applications</h2><p class="note">Configured protection and local HTTP reachability are separate. Reachability does not prove that every security control is active.</p><div class="table-wrap"><table>
<tr><th>Application</th><th>Host</th><th>Protection</th><th>Configuration</th><th>Reachability</th></tr>
<tr><td>SSHCPS Demo Web Application</td><td>Default Gateway</td><td>ModSecurity + OWASP CRS</td><td>Configured</td><td id="app-health-0">Checking</td></tr>
<tr><td>E-commerce</td><td>shop.local</td><td>ModSecurity + JWT + RBAC</td><td>Configured</td><td id="app-health-1">Checking</td></tr>
<tr><td>Banking</td><td>bank.local</td><td>ModSecurity + JWT + RBAC</td><td>Configured</td><td id="app-health-2">Checking</td></tr>
<tr><td>Education</td><td>college.local</td><td>ModSecurity + JWT + RBAC</td><td>Configured</td><td id="app-health-3">Checking</td></tr>
<tr><td>Healthcare</td><td>health.local</td><td>ModSecurity + JWT + RBAC</td><td>Configured</td><td id="app-health-4">Checking</td></tr>
</table></div></article></section><section id="page-sessions" class="workspace" hidden><article class="panel"><h2>Application Login & Session Security</h2><p>JWT sessions represent authenticated logins in registered applications. Revoked sessions are invalidated; expired sessions have ended. Manage sessions in the application administrator portal.</p><div class="table-wrap"><table id="session-security"></table></div></article></section><section id="page-reports" class="workspace" hidden><article class="panel"><h2>Controlled Test Results</h2><div class="table-wrap"><table id="security-report"></table></div><canvas height="320" id="securityChart" width="720" style="width:100%;max-width:720px;height:auto;" role="img" aria-label="Security simulation results"></canvas></article><article class="panel"><h2>Security Response Audit Trail</h2><a class="download" download href="/api/response-audit/export">Download Security Audit CSV</a><div class="table-wrap"><table id="response-audit"></table></div></article><article class="panel"><h2>Controlled Security Testing</h2><div class="summary-cards">
<div class="summary-card">
<h3>Total Simulations</h3>
<p id="total-simulations">0</p>
</div>
<div class="summary-card">
<h3>Blocked Attacks</h3>
<p id="total-blocked">0</p>
</div>
<div class="summary-card">
<h3>Overall Block Rate</h3>
<p id="block-rate">0%</p>
</div>
<div class="summary-card">
<h3>Allowed Requests</h3>
<p id="total-allowed">0</p>
</div>
<div class="summary-card">
<h3>Rejected Requests</h3>
<p id="total-rejected">0</p>
</div>
<div class="summary-card">
<h3>Tested Malicious Requests</h3>
<p id="total-malicious">0</p>
</div>
<div class="summary-card">
<h3>Test Attack Prevention Rate</h3>
<p id="prevention-rate">N/A</p>
</div>
</div><button onclick="runAttackSimulation()">Run Attack Simulation</button><p class="note" id="simulation-status">Ready to run local security tests. Results do not represent real-world prevention accuracy.</p></article><article class="panel"><h2>Attack Simulation History</h2><a class="download" download href="/api/attacks/export">Download CSV Report</a><div class="table-wrap"><table id="attacks">
<thead>
<tr>
<th>Timestamp</th>
<th>Attack Type</th>
<th>Target</th>
<th>HTTP Status</th>
<th>Result</th>
</tr>
</thead>
<tbody></tbody>
</table></div></article></section>
<section id="page-postgresql" class="workspace" hidden>

<div class="panel">
    <h2>PostgreSQL Database Explorer</h2>

    <p class="note">
        Live database inspection and secure data visibility.
        Read-only access.
    </p>

    <div class="summary-cards">
        <div class="summary-card">
            <h3>Connection Status</h3>
            <p id="pg-status">Checking</p>
        </div>

        <div class="summary-card">
            <h3>Database</h3>
            <p id="pg-name">-</p>
        </div>

        <div class="summary-card">
            <h3>Database Tables</h3>
            <p id="pg-total-tables">-</p>
        </div>

        <div class="summary-card">
            <h3>Selected Table Records</h3>
            <p id="pg-record-count">-</p>
        </div>
    </div>

    <p id="pg-version" class="note"></p>
</div>

<div class="panel">
    <h2>Database Access</h2>

    <label for="pg-table-select">Select Table:</label>

    <select id="pg-table-select"
            onchange="loadPostgreSQLExplorer()">

        <option value="applications">applications</option>
        <option value="users">users</option>
        <option value="user_roles">user_roles</option>
        <option value="sessions">sessions</option>
        <option value="secure_records">secure_records</option>
        <option value="security_audit">security_audit</option>
        <option value="session_policy_events">
            session_policy_events
        </option>
        <option value="session_request_proofs">
            session_request_proofs
        </option>

    </select>

    <button onclick="loadPostgreSQLExplorer()">
        Refresh Database
    </button>

    <p id="pg-message" class="status"></p>
</div>

<div class="panel">
    <h2>Database Tables</h2>
    <div class="table-wrap">
        <table id="pg-tables"></table>
    </div>
</div>

<div class="panel">
    <h2>Table Structure</h2>
    <div class="table-wrap">
        <table id="pg-schema"></table>
    </div>
</div>

<div class="panel">
    <h2>Live Database Records</h2>

    <p class="note">
        Displays up to 100 records.
        Password hashes, request-proof hashes,
        session identifiers and encryption keys
        are excluded from record output.
    </p>

    <div class="table-wrap">
        <table id="pg-records"></table>
    </div>
</div>

</section>
</main><script>const istFormat = new Intl.DateTimeFormat('en-GB', {timeZone:'Asia/Kolkata',year:'numeric',month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
function displayTime(value, column) {
    if (!['timestamp','last_seen','created_at','expires_at','blocked_at','verified_at'].includes(column) || typeof value !== 'string' || value === '-') return value;
    let t = value.replace(' ', 'T');
    if (!/(Z|[+-][0-9]{2}:?[0-9]{2})$/i.test(t)) t += '+05:30';
    const d = new Date(t);
    return Number.isNaN(d.getTime()) ? value : istFormat.format(d) + ' IST';
}
async function loadApplicationHealth() {
    if (document.getElementById('page-apps').hidden) return;
    try {
        const r = await fetch('/api/application-reachability');
        if (!r.ok) throw Error('Unavailable');
        (await r.json()).forEach((row,i) => {
            const cell = document.getElementById('app-health-'+i);
            if (!cell) return;
            cell.textContent = row.status === null ? 'Unreachable' : 'HTTP '+row.status;
            cell.style.color = row.status === 200 ? '#059669' : '#DC2626';
            cell.style.fontWeight = '600';
        });
    } catch(e) { document.querySelectorAll('[id^="app-health-"]').forEach(cell => cell.textContent = 'Unavailable'); }
}
const buttons = Array.from(document.querySelectorAll("nav button[data-page]"));
function selectPage(key) {
 const selected = buttons.find(b => b.dataset.page === key) || buttons[0];
 buttons.forEach(b => b.setAttribute("aria-current", String(b === selected)));
 document.querySelectorAll(".workspace").forEach(p => p.hidden = p.id !== "page-" + selected.dataset.page);
 document.getElementById("page-title").textContent = selected.textContent.trim().replace(/^\\d+\\s*/, "");
 window.scrollTo(0,0);
 loadApplicationHealth();
}
buttons.forEach(b => b.addEventListener("click", () => { location.hash = b.dataset.page; selectPage(b.dataset.page); }));
window.addEventListener("hashchange", () => selectPage(location.hash.slice(1)));
selectPage(location.hash.slice(1));


window.fetch = ((originalFetch) => (url, options = {}) => originalFetch(url, {...options, cache: "no-store"}))(window.fetch);
        function runAttackSimulation() {
            const status = document.getElementById("simulation-status");
            status.textContent = "Starting attack simulation...";
            fetch("/api/run-simulation", { method: "POST" })
                .then(response => response.json())
                .then(data => {
                    status.textContent = data.message;
                })
                .catch(() => {
                    status.textContent = "Could not start simulation.";
                });
        }



function getOpenExplanationKeys(table) {
    return new Set(
        Array.from(table.querySelectorAll("details[open]"))
            .map(item => item.dataset.explanationKey)
    );
}

function renderExplanation(cell, value, row, openKeys) {
    const text = String(value ?? "-");
    const marker = " | Technical details: ";
    const index = text.indexOf(marker);

    if (index === -1) {
        cell.textContent = text;
        return;
    }

    const plain = document.createElement("div");
    plain.textContent = text.slice(0, index);
    cell.appendChild(plain);

    const details = document.createElement("details");

    const key = JSON.stringify([
        row.id ?? "",
        row.timestamp ?? "",
        row.source_ip ?? "",
        row.browser ?? "",
        row.domain ?? "",
        text
    ]);

    details.dataset.explanationKey = key;
    details.open = openKeys.has(key);
    details.style.marginTop = "8px";

    const summary = document.createElement("summary");
    summary.textContent = "Technical details (SHAP)";
    summary.style.cursor = "pointer";
    summary.style.fontWeight = "bold";

    const technical = document.createElement("div");
    technical.textContent = text.slice(index + marker.length);
    technical.style.marginTop = "6px";
    technical.style.fontFamily = "monospace";
    technical.style.whiteSpace = "pre-wrap";
    technical.style.overflowWrap = "anywhere";

    details.appendChild(summary);
    details.appendChild(technical);
    cell.appendChild(details);
}

function renderSafeTable(element, columns, rows) {
    const table = document.getElementById(element);
    const openKeys = getOpenExplanationKeys(table);
    table.replaceChildren();
    const header = table.insertRow();
    for (const column of columns) {
        const th = document.createElement("th");
        th.textContent = column.replaceAll("_", " ").toUpperCase();
        header.appendChild(th);
    }
    if (!rows.length) { const cell = table.insertRow().insertCell(); cell.colSpan = columns.length; cell.className = "empty"; cell.textContent = "No records available"; return; }
    for (const row of rows) {
        const tr = table.insertRow();
        for (const c of columns) {
            const td = tr.insertCell();
            let value = row[c] ?? "-";
            if (c === "source_ip") {
                const source = value === "127.0.0.1" || value === "::1"
                    ? "WSL Localhost" : value === "192.168.0.104" ? "Windows WiFi"
                    : value === "172.19.70.115" ? "WSL Network" : "External / Other";
                value = value + " (" + source + ")";
            }
            if (["decision","severity","status","result","verification_status"].includes(c)) {
                const tag = document.createElement("span");
                const v = String(value).toUpperCase();
                tag.className = "tag " + (["NORMAL","ALLOWED","ACTIVE","RECOVERED","RESTORED","VERIFIED"].includes(v) ? "good" : ["ANOMALY","HIGH","CRITICAL","BLOCKED","REVOKED"].includes(v) ? "bad" : ["PENDING","SUSPENDED","MEDIUM","LEARNING","REJECTED"].includes(v) ? "warn" : "");
                tag.textContent = value; td.appendChild(tag);
            } else if (element === "ai" && c === "explanation") {
                renderExplanation(td, value, row, openKeys);
            } else {
                td.textContent = displayTime(value, c);
            }
        }
    }
}
async function loadTable(url, element, columns) {
    try {
        const response = await fetch(url);
        if (!response.ok) throw new Error("HTTP " + response.status);
        renderSafeTable(element, columns, await response.json());
    } catch (error) {
        console.error("Dashboard table error:", element, error);
        const table = document.getElementById(element);
        table.replaceChildren();
        table.insertRow().insertCell().textContent = "Temporarily unavailable";
    }
}
async function loadSummary() {
    const response = await fetch("/api/summary");
    if (!response.ok) throw new Error("Summary unavailable");
    const data = await response.json();
    const health = document.getElementById("refresh-health");
    health.textContent = "Summary updated " + istFormat.format(new Date()) + " IST";
    health.className = "status ok";

    document.getElementById("total-packets").innerText = Number(data.packets).toLocaleString();
    document.getElementById("total-traffic").innerText = data.traffic;
    document.getElementById("total-threats").innerText = data.threats;
    document.getElementById("total-anomalies").innerText = data.anomalies;
    document.getElementById("rate-limit-blocks").innerText = data.rate_limit_blocks;
document.getElementById("total-simulations").innerText = data.simulations;
document.getElementById("total-blocked").innerText = data.blocked;
document.getElementById("block-rate").innerText = data.block_rate + "%";
document.getElementById("total-allowed").innerText = data.allowed;
document.getElementById("total-rejected").innerText = data.rejected;
document.getElementById("total-malicious").innerText = data.malicious;
document.getElementById("prevention-rate").innerText =
    data.prevention_rate === null ? "N/A" : data.prevention_rate + "%";

}

async function refreshDashboard() {
    loadSummary().catch(() => { const h = document.getElementById("refresh-health"); h.textContent = "Summary unavailable"; h.className = "status bad"; });

    loadTable("/api/top-threat-ips", "top-threat-ips", [
        "source_ip", "threat_count", "last_seen"
    ]);

    loadTable("/api/rate-limit-blocks", "rate-limit-events", [
        "timestamp", "source_ip", "method",
        "endpoint", "status_code", "severity"
    ]);

    loadTable("/api/recent-events", "recent-events", [
        "timestamp", "event_type", "source_ip",
        "endpoint", "threat_message", "severity"
    ]);

    loadTable("/api/packets", "packets", [
        "timestamp", "source_ip", "destination_ip",
        "source_port", "destination_port", "protocol",
        "packet_size", "tcp_flags"
    ]);

    loadTable("/api/traffic", "traffic", [
        "timestamp", "source_ip", "method",
        "endpoint", "status_code"
    ]);

    fetch("/api/severity-summary")
        .then(response => response.json())
        .then(data => {
            renderSafeTable("severity-summary", ["severity", "total"], Object.entries(data).map(([severity,total]) => ({severity,total})));
        });

    loadTable("/api/threats", "threats", [
        "timestamp", "source_ip", "method",
        "endpoint", "rule_id", "threat_message", "severity"
    ]);
loadTable("/api/attacks", "attacks", [
    "timestamp", "attack_name", "target",
    "http_status", "result"
]);
    fetch("/api/security-report")
        .then(response => response.json())
        .then(report => {
            renderSafeTable("security-report", ["result", "total"], Object.entries(report).map(([result,total]) => ({result,total})));

            
            const canvas = document.getElementById("securityChart");
            const ctx = canvas.getContext("2d");

            canvas.width = 720;
            canvas.height = 320;

            ctx.clearRect(0, 0, canvas.width, canvas.height);

            const labels = ["ALLOWED", "BLOCKED", "REJECTED"];

            const values = labels.map(
                label => Number(report[label]) || 0
            );

            const colors = ["#059669", "#DC2626", "#D97706"];

            const total = values.reduce((a, b) => a + b, 0);

            const cx = 165;
            const cy = 160;
            const radius = 135;

            let angle = -Math.PI / 2;

            if (total === 0) {
                ctx.beginPath();
                ctx.arc(cx, cy, radius, 0, Math.PI * 2);
                ctx.fillStyle = "#E2E8F0";
                ctx.fill();

                ctx.fillStyle = "#475569";
                ctx.font = "bold 17px Arial";
                ctx.textAlign = "center";
                ctx.fillText("No simulations yet", cx, cy);
            } else {
                values.forEach((value, i) => {
                    if (value === 0) return;

                    const slice = value / total * Math.PI * 2;

                    ctx.beginPath();
                    ctx.moveTo(cx, cy);
                    ctx.arc(cx, cy, radius, angle, angle + slice);
                    ctx.closePath();

                    ctx.fillStyle = colors[i];
                    ctx.fill();

                    ctx.strokeStyle = "#FFFFFF";
                    ctx.lineWidth = 2;
                    ctx.stroke();

                    const mid = angle + slice / 2;

                    if (value / total >= 0.08) {
                        ctx.fillStyle = "#FFFFFF";
                        ctx.font = "bold 16px Arial";
                        ctx.textAlign = "center";
                        ctx.textBaseline = "middle";

                        ctx.fillText(
                            (value / total * 100).toFixed(1) + "%",
                            cx + Math.cos(mid) * radius * 0.65,
                            cy + Math.sin(mid) * radius * 0.65
                        );
                    }

                    angle += slice;
                });
            }

            ctx.textAlign = "left";
            ctx.textBaseline = "middle";

            labels.forEach((label, i) => {
                const y = 70 + i * 55;

                const percentage = total
                    ? (values[i] / total * 100).toFixed(1)
                    : "0.0";

                ctx.fillStyle = colors[i];
                ctx.fillRect(350, y - 10, 20, 20);

                ctx.fillStyle = "#0F172A";
                ctx.font = "bold 17px Arial";
                ctx.fillText(label, 385, y);

                ctx.fillStyle = "#334155";
                ctx.font = "16px Arial";
                ctx.fillText(
                    values[i] + " (" + percentage + "%)",
                    510, y
                );
            });

            ctx.strokeStyle = "#CBD5E1";
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(350, 225);
            ctx.lineTo(690, 225);
            ctx.stroke();

            ctx.fillStyle = "#475569";
            ctx.font = "16px Arial";
            ctx.fillText("TOTAL SIMULATIONS", 350, 250);

            ctx.fillStyle = "#0F172A";
            ctx.font = "bold 30px Arial";
            ctx.fillText(total, 350, 285);

        });

    loadTable("/api/ai", "ai", [
        "timestamp", "source_ip", "anomaly_score",
        "decision", "explanation"
    ]);

    loadTable("/api/notifications", "notifications", [
    "timestamp", "source_ip", "notification_type",
    "message", "severity", "is_read"
]);

loadTable("/api/response-audit", "response-audit", [
        "timestamp", "source_ip", "event", "details"
    ]);

    loadTable("/api/active-blocks", "active-blocks", [
        "ip", "blocked_at", "expires_at", "reason"
    ]);
    fetch("/api/response-summary")
        .then(response => response.json())
        .then(data => {
            document.getElementById("successful-blocks").textContent = data.successful_blocks;
            document.getElementById("pending-actions").textContent = data.pending_actions;
            document.getElementById("excluded-ips").textContent = data.excluded_ips;
        });

    loadTable("/api/responses", "responses", [
        "timestamp", "source_ip", "rule_id",
        "threat_message", "action", "status"
    ]);
}

refreshDashboard();
setInterval(() => { if (!document.hidden) refreshDashboard(); }, 30000);

async function loadBrowserEvents() {
    const response = await fetch("/api/browser-events");
    if (!response.ok) return;
    const rows = await response.json();
    const table = document.getElementById("browser-events");
    table.replaceChildren();
    const columns = [
        "timestamp", "browser", "domain", "protocol",
        "event_type", "tab_status", "request_count",
        "audible", "decision", "explanation"
    ];
    const header = table.insertRow();
    for (const column of columns) {
        const th = document.createElement("th");
        th.textContent = column.toUpperCase();
        header.appendChild(th);
    }
    for (const row of rows) {
        const tr = table.insertRow();
        for (const column of columns) {
            const cell = tr.insertCell();
            let value = row[column] ?? "-";

            if (column === "audible") {
                value = row.event_type === "NAVIGATION"
                    ? "-" : (row.audible ? "YES" : "NO");
            }

            if (column === "tab_status") {
                cell.style.color = value === "ACTIVE"
                    ? "#22c55e" : "#fbbf24";
            }

            if (column === "audible" && value === "YES") {
                cell.style.color = "#22c55e";
            }

            cell.textContent = displayTime(value, column);
        }
    }
}
loadBrowserEvents();
setInterval(() => { if (!document.hidden) loadBrowserEvents(); }, 15000);
async function loadBrowserAI() {
    try {
        const response = await fetch("/api/browser-ai");
        if (!response.ok) return;

        const rows = await response.json();
        const table = document.getElementById("browser-ai");

        const openKeys = getOpenExplanationKeys(table);
        table.replaceChildren();

        const columns = [
            "timestamp", "browser", "domain",
            "request_count", "anomaly_score",
            "decision", "explanation", "model_status"
        ];

        const header = table.insertRow();

        for (const column of columns) {
            const th = document.createElement("th");
            th.textContent = column.toUpperCase();
            header.appendChild(th);
        }

        for (const row of rows) {
            const tr = table.insertRow();

            for (const column of columns) {
                const cell = tr.insertCell();
                let value = row[column] ?? "-";

                if (column === "anomaly_score"
                    && typeof value === "number") {
                    value = value.toFixed(4);
                }

                if (column === "decision") {
                    const colors = {
                        NORMAL: "#22c55e",
                        ANOMALY: "#ef4444",
                        LEARNING: "#fbbf24"
                    };

                    cell.style.color =
                        colors[value] || "white";

                    cell.style.fontWeight = "bold";
                }

                if (column === "explanation") {
                    renderExplanation(cell, value, row, openKeys);
                } else {
                    cell.textContent = displayTime(value, column);
                }
            }
        }
    } catch (error) {
        console.error("Browser AI error:", error);
    }
}

loadBrowserAI();
setInterval(() => { if (!document.hidden) loadBrowserAI(); }, 15000);

async function loadBrowserResponseTable(endpoint, element, columns) {
    try {
        const response = await fetch(endpoint);
        if (!response.ok) throw new Error(response.status);

        const rows = await response.json();
        const table = document.getElementById(element);
        table.replaceChildren();

        const header = table.insertRow();

        for (const column of columns) {
            const th = document.createElement("th");
            th.textContent = column.replaceAll("_", " ").toUpperCase();
            header.appendChild(th);
        }

        if (!rows.length) {
            const cell = table.insertRow().insertCell();
            cell.colSpan = columns.length;
            cell.textContent = "No records available";
            return;
        }

        for (const row of rows) {
            const tr = table.insertRow();

            for (const column of columns) {
                const td = tr.insertCell();
                const value = row[column] ?? "-";
                td.textContent = displayTime(value, column);

                if (["ACTIVE", "BLOCK_APPLIED",
                     "TEMPORARY_RESTRICTION"].includes(value)) {
                    td.style.color = "#ef4444";
                    td.style.fontWeight = "bold";
                }

                if (["AUTOMATIC_RECOVERY", "BLOCK_REMOVED",
                     "RECOVERED", "POLICY_EXPIRED"].includes(value)) {
                    td.style.color = "#22c55e";
                    td.style.fontWeight = "bold";
                }
            }
        }
    } catch (error) {
        console.error("Browser response dashboard:", error);
    }
}

function loadBrowserResponseDashboard() {
    loadTable("/api/session-security", "session-security", ["domain", "status", "total"]);
    loadTable("/api/session-policy-audit", "session-policy-audit", ["timestamp", "domain", "source", "action"]);
    loadBrowserResponseTable(
        "/api/browser-verified-threats",
        "browser-verified-threats",
        [
            "timestamp",
            "browser",
            "domain",
            "request_id",
            "status_code",
            "verification_status",
            "verified_at",
            "response_status"
        ]
    );

    loadBrowserResponseTable(
        "/api/browser-active-restrictions",
        "browser-restrictions",
        ["browser", "domain", "reason",
         "created_at", "expires_at", "status"]
    );

    loadBrowserResponseTable(
        "/api/browser-response-audit",
        "browser-response-audit",
        ["timestamp", "browser", "domain",
         "action", "reason", "status"]
    );

    loadBrowserResponseTable(
        "/api/browser-recovery",
        "browser-recovery",
        ["timestamp", "browser", "domain",
         "action", "reason", "status"]
    );
}

loadBrowserResponseDashboard();
setInterval(() => { if (!document.hidden) loadBrowserResponseDashboard(); }, 15000);



        
setInterval(loadApplicationHealth, 30000);

let pgRequestSequence = 0;

async function loadPostgreSQLExplorer() {
    const sequence = ++pgRequestSequence;

    const table = document.getElementById(
        "pg-table-select"
    ).value;

    const status = document.getElementById("pg-status");
    const message = document.getElementById("pg-message");

    status.textContent = "Checking";
    message.textContent = "Loading database records...";

    ["pg-tables", "pg-schema", "pg-records"].forEach(id => {
        document.getElementById(id).replaceChildren();
    });

    try {
        const response = await fetch(
            "/api/postgresql-explorer?table=" +
            encodeURIComponent(table),
            {cache: "no-store"}
        );

        if (!response.ok) {
            throw new Error("Database unavailable");
        }

        const data = await response.json();

        if (sequence !== pgRequestSequence) return;

        status.textContent = "Connected";
        status.style.color = "#059669";

        document.getElementById("pg-name")
            .textContent = data.database;

        document.getElementById("pg-version")
            .textContent = "PostgreSQL " + data.version;

        document.getElementById("pg-total-tables")
            .textContent = data.tables.length;

        const selected = data.tables.find(
            item => item.name === table
        );

        document.getElementById("pg-record-count")
            .textContent = selected ? selected.records : 0;

        renderSafeTable(
            "pg-tables",
            ["name", "records"],
            data.tables
        );

        renderSafeTable(
            "pg-schema",
            ["column_name", "data_type"],
            data.schema
        );

        renderSafeTable(
            "pg-records",
            data.columns,
            data.rows
        );

        message.textContent =
            "Database refreshed successfully. Showing " +
            data.rows.length + " records.";

        message.className = "status ok";

    } catch (error) {
        if (sequence !== pgRequestSequence) return;

        status.textContent = "Unavailable";
        status.style.color = "#DC2626";

        ["pg-name", "pg-total-tables", "pg-record-count",
         "pg-version"].forEach(id => {
            document.getElementById(id).textContent = "-";
        });

        message.textContent =
            "Unable to access PostgreSQL.";

        message.className = "status bad";
    }
}

document.querySelector(
    '[data-page="postgresql"]'
).addEventListener("click", loadPostgreSQLExplorer);

window.addEventListener("hashchange", () => {
    if (location.hash === "#postgresql") {
        loadPostgreSQLExplorer();
    }
});

if (location.hash === "#postgresql") {
    loadPostgreSQLExplorer();
}

</script></body></html>
    """)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
