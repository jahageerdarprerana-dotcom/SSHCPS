from datetime import datetime, timezone, timedelta
from database_manager import connect


def verify_browser_threats():

    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(minutes=2)).isoformat()

    with connect() as conn:

        pending = conn.execute("""
            SELECT id, browser, domain, request_id
            FROM browser_threat_correlations
            WHERE verification_status = 'PENDING'
            ORDER BY id
            LIMIT 100
        """).fetchall()

        for event_id, browser, domain, request_id in pending:

            confirmed = conn.execute("""
                SELECT COUNT(*)
                FROM security_events
                WHERE event_type = 'THREAT'
                  AND request_id = ?
                  AND application_host = ?
                  AND security_action = 'BLOCKED'
                  AND rule_id = '949110'
                  AND julianday(timestamp, 'utc')
                      >= julianday('now', '-2 minutes')
            """, (request_id, domain)).fetchone()[0]

            if confirmed:

                conn.execute("""
                    UPDATE browser_threat_correlations
                    SET verification_status = 'VERIFIED',
                        verified_at = ?
                    WHERE id = ?
                      AND verification_status = 'PENDING'
                      AND timestamp >= ?
                """, (
                    now.isoformat(),
                    event_id,
                    cutoff
                ))

                print(
                    "OWASP MATCH:",
                    browser,
                    domain,
                    request_id
                )

        conn.execute("""
            UPDATE browser_threat_correlations
            SET verification_status = 'EXPIRED',
                response_status = 'NO_ACTION'
            WHERE verification_status = 'PENDING'
              AND timestamp < ?
        """, (cutoff,))


if __name__ == "__main__":
    verify_browser_threats()
    print("SUCCESS: Browser threat verifier ready.")
