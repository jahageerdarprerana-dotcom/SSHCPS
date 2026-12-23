import sqlite3
import time
import ipaddress
import subprocess
from datetime import datetime, timedelta
from database_manager import connect as db_connect

DB_NAME = "/home/varun/SSHCPS/sshcps.db"
BLOCKLIST = "/etc/nginx/sshcps-blocklist.conf"
THRESHOLD = 5
WINDOW_MINUTES = 5
BLOCK_MINUTES = 10


def update_nginx_blocklist(conn):
    cursor = conn.cursor()
    now = datetime.now()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS response_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_ip TEXT,
            event TEXT,
            details TEXT
        )
    """)

    expired = cursor.execute("""
        SELECT ip, reason FROM ip_blocks WHERE expires_at <= ?
    """, (now.isoformat(),)).fetchall()

    for ip, reason in expired:
        cursor.execute("""
            INSERT INTO response_audit
            (timestamp, source_ip, event, details)
            VALUES (?, ?, 'IP_BLOCK_EXPIRED', ?)
        """, (now.isoformat(), reason))

    cursor.execute("""
        DELETE FROM ip_blocks WHERE expires_at <= ?
    """, (now.isoformat(),))

    active = cursor.execute("""
        SELECT ip FROM ip_blocks
        WHERE expires_at > ?
    """, (now.isoformat(),)).fetchall()

    lines = ["# SSHCPS automatic IP blocklist"]
    lines += [f"deny {ip};" for (ip,) in active]

    with open(BLOCKLIST, "w") as file:
        file.write("\n".join(lines) + "\n")

    test = subprocess.run(["sudo", "nginx", "-t"], capture_output=True)
    if test.returncode == 0:
        subprocess.run(["sudo", "systemctl", "reload", "nginx"], check=True)
        return True

    print("Nginx configuration test failed:", test.stderr.decode())
    return False


def response_engine():
    conn = db_connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS response_actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_ip TEXT,
            rule_id TEXT,
            threat_message TEXT,
            action TEXT,
            status TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ip_blocks (
            ip TEXT PRIMARY KEY,
            blocked_at TEXT,
            expires_at TEXT,
            reason TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_ip TEXT,
            notification_type TEXT,
            message TEXT,
            severity TEXT,
            is_read INTEGER DEFAULT 0
        )
    """)
    conn.commit()

    print("SSHCPS Automatic Response Engine Started...")
    last_id = cursor.execute("""
        SELECT COALESCE(MAX(id), 0)
        FROM security_events WHERE event_type = 'THREAT'
    """).fetchone()[0]

    update_nginx_blocklist(conn)

    while True:
        expired_before = cursor.execute("""
            SELECT COUNT(*) FROM ip_blocks WHERE expires_at <= ?
        """, (datetime.now().isoformat(),)).fetchone()[0]

        if expired_before:
            update_nginx_blocklist(conn)

        threats = cursor.execute("""
            SELECT id, source_ip, rule_id, threat_message
            FROM security_events
            WHERE event_type = 'THREAT' AND id > ?
            ORDER BY id
        """, (last_id,)).fetchall()

        for threat_id, ip, rule_id, message in threats:
            last_id = threat_id
            action = "SECURITY_REVIEW_REQUIRED"
            status = "RECORDED"

            try:
                address = ipaddress.ip_address(ip)
                if address.is_global:
                    cutoff = (datetime.now() -
                              timedelta(minutes=WINDOW_MINUTES)).isoformat()

                    count = cursor.execute("""
                        SELECT COUNT(*) FROM security_events
                        WHERE event_type = 'THREAT'
                        AND source_ip = ? AND timestamp >= ?
                    """, (ip, cutoff)).fetchone()[0]

                    if count >= THRESHOLD:
                        expires = (datetime.now() +
                                   timedelta(minutes=BLOCK_MINUTES)).isoformat()

                        reason = f"{count} threats in 5 minutes"
                        cursor.execute("""
                            INSERT OR IGNORE INTO ip_blocks
                            (ip, blocked_at, expires_at, reason)
                            VALUES (?, ?, ?, ?)
                        """, (ip, datetime.now().isoformat(), expires, reason))

                        if cursor.rowcount == 1:
                            cursor.execute("""
                                INSERT INTO response_audit
                                (timestamp, source_ip, event, details)
                                VALUES (?, ?, 'IP_BLOCK_CREATED', ?)
                            """, (datetime.now().isoformat(), ip, reason))

                            cursor.execute("""
                                INSERT INTO security_notifications
                                (timestamp, source_ip, notification_type, message, severity)
                                VALUES (?, ?, 'IP_BLOCKED', ?, 'CRITICAL')
                            """, (datetime.now().isoformat(), ip,
                                  f"Automatic temporary IP block activated: {reason}"))

                        action = "TEMPORARY_IP_BLOCK"
                        status = "PENDING_RELOAD"
                else:
                    action = "LOCAL_OR_PRIVATE_IP_EXCLUDED"
                    cursor.execute("""
                        INSERT INTO response_audit
                        (timestamp, source_ip, event, details)
                        VALUES (?, ?, 'IP_EXCLUDED', 'Local or private IP excluded from blocking')
                    """, (datetime.now().isoformat(), ip))
            except ValueError:
                action = "INVALID_IP_EXCLUDED"
                cursor.execute("""
                    INSERT INTO response_audit
                    (timestamp, source_ip, event, details)
                    VALUES (?, ?, 'INVALID_IP_EXCLUDED', 'Invalid source IP address')
                """, (datetime.now().isoformat(), str(ip)))

            cursor.execute("""
                INSERT INTO response_actions
                (timestamp, source_ip, rule_id, threat_message, action, status)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (datetime.now().isoformat(), ip, rule_id,
                  message, action, status))

            cursor.execute("""
                INSERT INTO security_notifications
                (timestamp, source_ip, notification_type, message, severity)
                VALUES (?, ?, 'THREAT_DETECTED', ?, 'HIGH')
            """, (datetime.now().isoformat(), ip,
                  f"{rule_id or 'Security threat'}: {message or 'Threat detected'}"))

            print("Threat response:", ip, action)

        conn.commit()

        if any(row[6] == "PENDING_RELOAD" for row in
               cursor.execute("""
                   SELECT * FROM response_actions
                   ORDER BY id DESC LIMIT ?
               """, (len(threats),)).fetchall()):
            if update_nginx_blocklist(conn):
                cursor.execute("""
                    UPDATE response_actions
                    SET status = 'BLOCKED'
                    WHERE status = 'PENDING_RELOAD'
                """)
                conn.commit()


        time.sleep(2)


if __name__ == "__main__":
    response_engine()
