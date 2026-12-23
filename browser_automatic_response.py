from datetime import datetime, timezone, timedelta
from database_manager import connect

CONTROLLED_DOMAINS = {
    "shop.local",
    "bank.local",
    "college.local"
}

BLOCK_MINUTES = 2


def process_verified_threats():

    now = datetime.now(timezone.utc)
    timestamp = now.isoformat()
    cutoff = (now - timedelta(minutes=2)).isoformat()
    expires = (now + timedelta(
        minutes=BLOCK_MINUTES
    )).isoformat()

    with connect() as conn:

        conn.execute("BEGIN IMMEDIATE")

        conn.execute("""
            UPDATE browser_threat_correlations
            SET response_status = 'STALE'
            WHERE verification_status = 'VERIFIED'
              AND response_status = 'PENDING'
              AND timestamp < ?
        """, (cutoff,))

        rows = conn.execute("""
            SELECT id, browser, domain, request_id
            FROM browser_threat_correlations
            WHERE verification_status = 'VERIFIED'
              AND response_status = 'PENDING'
              AND timestamp >= ?
            ORDER BY id
            LIMIT 100
        """, (cutoff,)).fetchall()

        for event_id, browser, domain, request_id in rows:

            if domain not in CONTROLLED_DOMAINS:
                conn.execute("""
                    UPDATE browser_threat_correlations
                    SET response_status = 'NO_ACTION'
                    WHERE id = ?
                """, (event_id,))
                continue

            active = conn.execute("""
                SELECT id FROM browser_restrictions
                WHERE browser = ?
                  AND domain = ?
                  AND status = 'ACTIVE'
                  AND expires_at > ?
            """, (browser, domain, timestamp)).fetchone()

            if active:
                conn.execute("""
                    UPDATE browser_threat_correlations
                    SET response_status = 'ALREADY_RESTRICTED'
                    WHERE id = ?
                """, (event_id,))
                continue

            reason = (
                "Verified OWASP threat. Request ID: "
                + request_id
            )

            conn.execute("""
                INSERT INTO browser_restrictions
                (domain, browser, reason, created_at,
                 expires_at, status)
                VALUES (?, ?, ?, ?, ?, 'ACTIVE')
            """, (
                domain, browser, reason,
                timestamp, expires
            ))

            conn.execute("""
                INSERT INTO browser_response_audit
                (timestamp, browser, domain,
                 action, reason, status)
                VALUES (?, ?, ?,
                        'TEMPORARY_RESTRICTION',
                        ?, 'POLICY_CREATED')
            """, (
                timestamp, browser, domain, reason
            ))

            conn.execute("""
                UPDATE browser_threat_correlations
                SET response_status = 'POLICY_CREATED'
                WHERE id = ?
            """, (event_id,))

            print(
                "AUTOMATIC RESTRICTION:",
                browser, domain,
                "Duration:", BLOCK_MINUTES, "minutes"
            )


if __name__ == "__main__":
    print("Automatic response module ready.")
