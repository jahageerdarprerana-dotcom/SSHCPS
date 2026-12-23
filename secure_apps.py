from flask import Flask, request, jsonify, render_template_string
from secure_core import (
    get_db, verify_password, create_session,
    validate_session, get_roles, has_role,
    encrypt_field, decrypt_field, audit_event
)

from session_policy import ADMIN_ROLES, issue_proof, consume_proof, record_denial, transition
import uuid

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 16384

APPLICATIONS = {
    "shop.local": {
        "name": "E-commerce Portal",
        "roles": ["CUSTOMER", "SELLER", "ADMIN"],
        "field": "Order Information"
    },
    "bank.local": {
        "name": "Banking Portal",
        "roles": ["CUSTOMER", "EMPLOYEE", "ADMIN"],
        "field": "Account Information"
    },
    "college.local": {
        "name": "Education Portal",
        "roles": ["STUDENT", "FACULTY", "ADMIN"],
        "field": "Student Information"
    },
    "health.local": {
        "name": "Healthcare Portal",
        "roles": ["PATIENT", "DOCTOR", "SYSTEM_ADMIN"],
        "field": "Patient Information"
    }
}

def current_application():
    domain = request.host.split(":")[0].lower()

    if domain not in APPLICATIONS:
        return None

    with get_db() as conn:
        return conn.execute("""
            SELECT * FROM applications
            WHERE domain = %s AND status = 'ACTIVE'
        """, (domain,)).fetchone()

def authenticated_session(application):
    header = request.headers.get("Authorization", "")

    if not header.startswith("Bearer "):
        return None

    session = validate_session(header[7:], application["id"])
    if session and request.path != "/api/session-proof":
        if not consume_proof(
            session,
            request.headers.get("X-SSHCPS-Session-Proof")
        ):
            return None
    return session

@app.route("/")
def home():
    application = current_application()

    if not application:
        return jsonify(error="Unknown application"), 404

    config = APPLICATIONS[application["domain"]]

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>{{ name }}</title>
        <style>
            body {
                background: #0f172a;
                color: #e2e8f0;
                font-family: Arial, sans-serif;
                padding: 40px;
            }
            main {
                max-width: 650px;
                margin: auto;
                background: #1e293b;
                padding: 30px;
                border-radius: 12px;
            }
            input, button {
                box-sizing: border-box;
                padding: 12px;
                margin: 7px 0;
                border-radius: 6px;
                border: 0;
                width: 100%;
            }
            button {
                background: #2563eb;
                color: white;
                cursor: pointer;
            }
            pre {
                white-space: pre-wrap;
                overflow-wrap: anywhere;
            }
        </style>
    </head>
    <body>
    <main>
        <h1>{{ name }}</h1>
        <p>Protected by SSHCPS Security System</p>
        <p>JWT | RBAC | Encrypted Data</p>

        <h2>Secure Login</h2>
        <input id="username" placeholder="Username">
        <input id="password" type="password"
               placeholder="Password">
        <button onclick="login()">Login</button>

        <h2>{{ field }}</h2>
        <input id="record" placeholder="Enter demo information">
        <button onclick="saveRecord()">Save Encrypted Record</button>
        <button onclick="readRecords()">View My Records</button>
        <button onclick="adminAccess()">Admin Access</button>
        <button onclick="logout()">Logout</button>
        <h2>Session Security (administrator only)</h2>
        <button onclick="callApi('/api/security/sessions')">View Application Sessions</button>
        <input id="target-session" placeholder="Target session ID">
        <button onclick="sessionAction('suspend')">Suspend for 2 minutes</button>
        <button onclick="sessionAction('restore')">Restore suspended session</button>
        <button onclick="sessionAction('revoke')">Revoke session</button>
        {% if name == "Healthcare Portal" %}
        <h2>Healthcare role demonstration (synthetic data only)</h2>
        <button onclick="callApi('/api/clinical')">Doctor / System Admin access</button>
        {% endif %}

        <pre id="output">Awaiting login...</pre>
    </main>

    <script>
    let token = "";

    async function callApi(path, method="GET", data=null) {
        const options = {
            method,
            headers: {
                "Content-Type": "application/json",
                "Authorization": "Bearer " + token
            }
        };

        if (data !== null)
            options.body = JSON.stringify(data);

        if (token && path !== "/api/login") {
            const proofResponse = await fetch("/api/session-proof", {
                method: "POST", headers: {Authorization: "Bearer " + token}
            });
            if (proofResponse.ok) {
                options.headers["X-SSHCPS-Session-Proof"] = (await proofResponse.json()).proof;
            }
        }
        const response = await fetch(path, options);
        const result = await response.json().catch(() => ({status: response.status, error: "Request rejected by gateway"}));

        const display = {...result};
        delete display.token;

        document.getElementById("output").textContent =
            JSON.stringify(display, null, 2);

        return result;
    }

    async function login() {
        token = "";
        const result = await callApi("/api/login", "POST", {
            username: document.getElementById("username").value,
            password: document.getElementById("password").value
        });

        token = result.token || "";
        document.getElementById("password").value = "";
    }

    function saveRecord() {
        callApi("/api/records", "POST", {
            data: document.getElementById("record").value
        });
    }

    function readRecords() {
        callApi("/api/records");
    }

    function adminAccess() {
        callApi("/api/admin");
    }

    function sessionAction(action) {
        if (!confirm("Apply " + action + " to this session?")) return;
        callApi("/api/security/session-action", "POST", {
            session_id: document.getElementById("target-session").value, action
        });
    }
    async function logout() {
        await callApi("/api/logout", "POST");
        token = "";
    }
    </script>
    </body>
    </html>
    """, name=config["name"], field=config["field"])

@app.route("/api/login", methods=["POST"])
def login():
    application = current_application()

    if not application:
        return jsonify(error="Unknown application"), 404

    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))

    with get_db() as conn:
        user = conn.execute("""
            SELECT * FROM users WHERE username = %s
        """, (username,)).fetchone()

    if not user or not verify_password(
        user["password_hash"], password
    ):
        audit_event(
            application["id"], None,
            "LOGIN_FAILED",
            {"source_ip": request.remote_addr}
        )
        return jsonify(error="Invalid credentials"), 401

    roles = get_roles(user["id"], application["id"])

    if not roles:
        return jsonify(error="Application access denied"), 403

    token = create_session(
        user["id"], application["id"],
        request.remote_addr
    )

    session = validate_session(token, application["id"])

    audit_event(
        application["id"], session["session_id"],
        "LOGIN_SUCCESS", {"username": username}
    )

    return jsonify(
        status="LOGIN_SUCCESS",
        username=username,
        roles=roles,
        token=token
    )

@app.route("/api/records", methods=["GET", "POST"])
def records():
    application = current_application()

    if not application:
        return jsonify(error="Unknown application"), 404

    session = authenticated_session(application)

    if not session:
        return jsonify(error="Invalid or inactive session"), 401

    uid = session["user_id"]
    aid = application["id"]

    if not has_role(uid, aid,
                    APPLICATIONS[application["domain"]]["roles"]):
        record_denial(session)
        return jsonify(error="Access denied"), 403

    with get_db() as conn:
        if request.method == "POST":
            data = request.get_json(silent=True) or {}
            value = str(data.get("data", "")).strip()

            if not value or len(value) > 2000:
                return jsonify(error="Invalid record"), 400

            conn.execute("""
                INSERT INTO secure_records
                (application_id, user_id, encrypted_data)
                VALUES (%s, %s, %s)
            """, (aid, uid, encrypt_field(value)))

            return jsonify(
                status="SAVED",
                encryption="Field-level encryption enabled"
            )

        rows = conn.execute("""
            SELECT id, encrypted_data
            FROM secure_records
            WHERE application_id = %s AND user_id = %s
            ORDER BY id DESC
            LIMIT 50
        """, (aid, uid)).fetchall()

    return jsonify(records=[
        {
            "id": row["id"],
            "data": decrypt_field(row["encrypted_data"])
        }
        for row in rows
    ])

@app.route("/api/admin")
def admin():
    application = current_application()

    if not application:
        return jsonify(error="Unknown application"), 404

    session = authenticated_session(application)

    if not session:
        return jsonify(error="Invalid session"), 401

    if not has_role(
        session["user_id"], application["id"], ADMIN_ROLES
    ):
        audit_event(
            application["id"], session["session_id"],
            "RBAC_ACCESS_DENIED", {}
        )
        record_denial(session)
        return jsonify(error="Administrator role required"), 403

    return jsonify(
        status="AUTHORIZED",
        message="Administrator access granted"
    )

@app.route("/api/logout", methods=["POST"])
def logout():
    application = current_application()

    if not application:
        return jsonify(error="Unknown application"), 404

    session = authenticated_session(application)

    if not session:
        return jsonify(error="Invalid session"), 401

    with get_db() as conn:
        conn.execute("""
            UPDATE sessions
            SET status = 'REVOKED', reason = 'User logout'
            WHERE session_id = %s
        """, (session["session_id"],))

    audit_event(
        application["id"], session["session_id"],
        "SESSION_REVOKED", {"reason": "User logout"}
    )

    return jsonify(status="SESSION_REVOKED")


@app.post("/api/session-proof")
def session_proof():
    application = current_application()
    session = authenticated_session(application) if application else None
    if not session:
        return jsonify(error="Invalid session"), 401
    response = jsonify(proof=issue_proof(session))
    response.headers["Cache-Control"] = "no-store"
    return response

def admin_session():
    application = current_application()
    session = authenticated_session(application) if application else None
    if not session:
        return None, (jsonify(error="Invalid session"), 401)
    if not has_role(session["user_id"], application["id"], ADMIN_ROLES):
        record_denial(session)
        return None, (jsonify(error="Administrator role required"), 403)
    return session, None

@app.get("/api/security/sessions")
def list_sessions():
    session, error = admin_session()
    if error:
        return error
    with get_db() as conn:
        rows = conn.execute("""
            SELECT s.session_id, u.username, s.status, s.expires_at, s.suspended_until, s.reason
            FROM sessions s JOIN users u ON s.user_id=u.id
            WHERE s.application_id=%s ORDER BY s.expires_at DESC LIMIT 100
        """, (session["application_id"],)).fetchall()
    return jsonify(sessions=[{**r, "session_id":str(r["session_id"])} for r in rows])

@app.post("/api/security/session-action")
def session_action():
    session, error = admin_session()
    if error:
        return error
    data = request.get_json(silent=True) or {}
    action = data.get("action")
    if action not in ("suspend", "restore", "revoke"):
        return jsonify(error="Invalid action"), 400
    try:
        target = str(uuid.UUID(str(data.get("session_id",""))))
    except ValueError:
        return jsonify(error="Invalid session ID"), 400
    if target == str(session["session_id"]):
        return jsonify(error="Cannot target your own administrator session"), 400
    with get_db() as conn:
        changed = transition(conn, session["application_id"], target, action,
                             "Manual administrator action", str(session["session_id"]))
        if changed:
            conn.execute("""
                INSERT INTO session_policy_events(event_id, session_id, application_id, source, action)
                VALUES (%s,%s,%s,'MANUAL_ADMIN',%s)
            """, ("manual:"+uuid.uuid4().hex,target,session["application_id"],
                  {"suspend":"SUSPENDED","restore":"RESTORED","revoke":"REVOKED"}[action]))
    return (jsonify(status="APPLIED"), 200) if changed else (jsonify(error="No eligible application session"), 409)

@app.get("/api/clinical")
def clinical():
    application = current_application()
    if not application or application["domain"] != "health.local":
        return jsonify(error="Unknown application"), 404
    session = authenticated_session(application)
    if not session:
        return jsonify(error="Invalid session"), 401
    if not has_role(session["user_id"], application["id"], ["DOCTOR", "SYSTEM_ADMIN"]):
        record_denial(session)
        return jsonify(error="Doctor or system administrator required"), 403
    return jsonify(status="AUTHORIZED", message="Synthetic clinical module; no real patient data.")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5002, debug=False)
