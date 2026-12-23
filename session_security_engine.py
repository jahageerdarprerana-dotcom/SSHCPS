from secure_core import get_db
import json


def suspend_session(application_id, session_id,
                    reason, minutes=2):

    if not 1 <= minutes <= 60:
        raise ValueError("Invalid suspension duration")

    with get_db() as conn:

        session = conn.execute("""
            UPDATE sessions
            SET status = 'SUSPENDED',
                suspended_until = NOW() +
                    (%s * INTERVAL '1 minute'),
                reason = %s
            WHERE session_id = %s
              AND application_id = %s
              AND status = 'ACTIVE'
              AND expires_at > NOW()
            RETURNING session_id
        """, (
            minutes, reason,
            session_id, application_id
        )).fetchone()

        if not session:
            return False

        conn.execute("""
            INSERT INTO security_audit
            (application_id, session_id,
             event_type, details)
            VALUES (%s, %s, %s, %s)
        """, (
            application_id, session_id,
            "SESSION_SUSPENDED",
            json.dumps({
                "reason": reason,
                "duration_minutes": minutes
            })
        ))

    return True


def revoke_session(application_id, session_id, reason):

    with get_db() as conn:

        session = conn.execute("""
            UPDATE sessions
            SET status = 'REVOKED',
                suspended_until = NULL,
                reason = %s
            WHERE session_id = %s
              AND application_id = %s
              AND status IN ('ACTIVE', 'SUSPENDED')
              AND expires_at > NOW()
            RETURNING session_id
        """, (
            reason, session_id, application_id
        )).fetchone()

        if not session:
            return False

        conn.execute("""
            INSERT INTO security_audit
            (application_id, session_id,
             event_type, details)
            VALUES (%s, %s, %s, %s)
        """, (
            application_id, session_id,
            "SESSION_REVOKED",
            json.dumps({"reason": reason})
        ))

    return True


def recover_sessions():

    with get_db() as conn:

        expired = conn.execute("""
            UPDATE sessions
            SET status = 'EXPIRED',
                suspended_until = NULL,
                reason = 'Session lifetime expired'
            WHERE status IN ('ACTIVE', 'SUSPENDED')
              AND expires_at <= NOW()
            RETURNING application_id, session_id
        """).fetchall()

        recovered = conn.execute("""
            UPDATE sessions
            SET status = 'ACTIVE',
                suspended_until = NULL,
                reason = 'Automatic security recovery'
            WHERE status = 'SUSPENDED'
              AND suspended_until <= NOW()
              AND expires_at > NOW()
            RETURNING application_id, session_id
        """).fetchall()

        for event_type, rows in [
            ("SESSION_EXPIRED", expired),
            ("SESSION_RECOVERED", recovered)
        ]:
            for row in rows:

                conn.execute("""
                    INSERT INTO security_audit
                    (application_id, session_id,
                     event_type, details)
                    VALUES (%s, %s, %s, %s)
                """, (
                    row["application_id"],
                    row["session_id"],
                    event_type,
                    json.dumps({
                        "reason": "Automatic session lifecycle management"
                    })
                ))

    return {
        "expired": len(expired),
        "recovered": len(recovered)
    }


if __name__ == "__main__":
    print("SUCCESS: Session Security Engine ready.")
