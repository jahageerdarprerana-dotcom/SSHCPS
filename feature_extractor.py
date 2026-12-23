import sqlite3
from datetime import datetime

DB_NAME = "/home/varun/SSHCPS/sshcps.db"

def extract_features():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            source_ip,
            COUNT(*) AS total_requests,
            SUM(CASE WHEN method = 'GET' THEN 1 ELSE 0 END),
            SUM(CASE WHEN method = 'POST' THEN 1 ELSE 0 END),
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END),
            COUNT(DISTINCT endpoint)
        FROM security_events
        WHERE event_type = 'TRAFFIC'
        GROUP BY source_ip
    """)

    results = cursor.fetchall()

    print("\nSSHCPS Behavioural Features")
    print("-" * 40)

    for row in results:
        print({
            "source_ip": row[0],
            "total_requests": row[1],
            "get_requests": row[2],
            "post_requests": row[3],
            "failed_requests": row[4],
            "unique_endpoints": row[5]
        })

    conn.close()

if __name__ == "__main__":
    extract_features()
