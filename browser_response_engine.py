from session_security_engine import recover_sessions
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from database_manager import connect as db_connect
from browser_threat_verifier import verify_browser_threats
from browser_automatic_response import process_verified_threats

DB_NAME = "sshcps.db"

CONTROLLED_DOMAINS = {
    "shop.local",
    "bank.local",
    "college.local", "health.local",
    "example.com",
    "example.local"
}

BLOCK_MINUTES = 2

def restrict_domain(browser, domain, reason):
    if domain not in CONTROLLED_DOMAINS:
        return False

    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=BLOCK_MINUTES)

    with db_connect(DB_NAME, timeout=30) as conn:
        conn.execute("BEGIN IMMEDIATE")

        existing = conn.execute("""
            SELECT id FROM browser_restrictions
            WHERE browser = ? AND domain = ?
              AND status = 'ACTIVE'
              AND expires_at > ?
        """, (browser, domain, now.isoformat())).fetchone()

        if existing:
            return False

        conn.execute("""
            INSERT INTO browser_restrictions
            (domain, browser, reason, created_at,
             expires_at, status)
            VALUES (?, ?, ?, ?, ?, 'ACTIVE')
        """, (
            domain, browser, reason,
            now.isoformat(), expires.isoformat()
        ))

        conn.execute("""
            INSERT INTO browser_response_audit
            (timestamp, browser, domain,
             action, reason, status)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            now.isoformat(), browser, domain,
            "TEMPORARY_RESTRICTION",
            reason, "POLICY_CREATED"
        ))

    print("Restriction created:", browser, domain)
    return True


def recover_domains():
    now = datetime.now(timezone.utc).isoformat()

    with db_connect(DB_NAME, timeout=30) as conn:
        conn.execute("BEGIN IMMEDIATE")

        expired = conn.execute("""
            SELECT id, browser, domain
            FROM browser_restrictions
            WHERE status = 'ACTIVE'
              AND expires_at <= ?
        """, (now,)).fetchall()

        for restriction_id, browser, domain in expired:
            conn.execute("""
                UPDATE browser_restrictions
                SET status = 'RECOVERED'
                WHERE id = ?
            """, (restriction_id,))

            conn.execute("""
                INSERT INTO browser_response_audit
                (timestamp, browser, domain,
                 action, reason, status)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                now, browser, domain,
                "AUTOMATIC_RECOVERY",
                "Restriction period expired",
                "POLICY_EXPIRED"
            ))

            print("Recovery policy:", browser, domain)



if __name__ == "__main__":
    print("SSHCPS Browser Response Engine Started.")

    while True:

        try:
            recover_domains()
        except Exception as error:
            print("Automatic recovery error:", repr(error))

        try:
            verify_browser_threats()
        except Exception as error:
            print("Threat verification error:", repr(error))

        try:
            process_verified_threats()
        except Exception as error:
            print("Automatic response error:", repr(error))

        try:
            result = recover_sessions()

            if result["recovered"] or result["expired"]:
                print("SESSION LIFECYCLE:", result)

        except Exception as error:
            print("Session recovery error:", repr(error))

        time.sleep(5)
