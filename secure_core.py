import os
import uuid
import jwt
import psycopg
import json

from datetime import datetime, timedelta, timezone
from pathlib import Path
from dotenv import load_dotenv
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash, check_password_hash
from psycopg.rows import dict_row

load_dotenv(Path(__file__).resolve().parent / ".env")

JWT_SECRET = os.environ["JWT_SECRET"]
cipher = Fernet(os.environ["FIELD_ENCRYPTION_KEY"].encode())

def get_db():
    return psycopg.connect(
        host=os.environ["DB_HOST"],
        port=os.environ["DB_PORT"],
        dbname=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        row_factory=dict_row
    )

def encrypt_field(value):
    return cipher.encrypt(str(value).encode())

def decrypt_field(value):
    return cipher.decrypt(bytes(value)).decode()

def hash_password(password):
    return generate_password_hash(password)

def verify_password(password_hash, password):
    return check_password_hash(password_hash, password)

def create_session(user_id, application_id, source_ip):
    session_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=1)

    with get_db() as conn:
        conn.execute("""
            INSERT INTO sessions
            (session_id, user_id, application_id,
             source_ip, status, expires_at)
            VALUES (%s, %s, %s, %s, 'ACTIVE', %s)
        """, (session_id, user_id, application_id,
              source_ip, expires))

    return jwt.encode({
        "sub": str(user_id),
        "sid": session_id,
        "aud": str(application_id),
        "iss": "SSHCPS",
        "iat": now,
        "exp": expires
    }, JWT_SECRET, algorithm="HS256")

def validate_session(token, application_id):
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=["HS256"],
            audience=str(application_id),
            issuer="SSHCPS",
            options={"require": ["exp", "sub", "sid", "aud", "iss"]}
        )

        with get_db() as conn:
            session = conn.execute("""
                SELECT * FROM sessions
                WHERE session_id = %s
                AND user_id = %s
                AND application_id = %s
                AND status = 'ACTIVE'
                AND expires_at > NOW()
            """, (
                payload["sid"],
                int(payload["sub"]),
                application_id
            )).fetchone()

        return session

    except (jwt.InvalidTokenError, ValueError, KeyError):
        return None

def get_roles(user_id, application_id):
    with get_db() as conn:
        rows = conn.execute("""
            SELECT role FROM user_roles
            WHERE user_id = %s
            AND application_id = %s
        """, (user_id, application_id)).fetchall()

    return [row["role"] for row in rows]

def has_role(user_id, application_id, allowed_roles):
    return bool(set(get_roles(user_id, application_id))
                & set(allowed_roles))

def audit_event(application_id, session_id, event_type, details):
    with get_db() as conn:
        conn.execute("""
            INSERT INTO security_audit
            (application_id, session_id, event_type, details)
            VALUES (%s, %s, %s, %s)
        """, (application_id, session_id,
              event_type, json.dumps(details)))

if __name__ == "__main__":
    with get_db() as conn:
        print("PostgreSQL connection: OK")

    encrypted = encrypt_field("SSHCPS_TEST")
    assert decrypt_field(encrypted) == "SSHCPS_TEST"

    print("Field-level encryption: OK")
    print("JWT security module: Loaded")
    print("Application-wise RBAC module: Loaded")
    print("Session management module: Loaded")
