import sqlite3
import json
from datetime import datetime

DB_NAME = "sshcps.db"

def initialize_database():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            source_ip TEXT,
            method TEXT,
            endpoint TEXT,
            status_code INTEGER,
            rule_id TEXT,
            threat_message TEXT,
            severity TEXT,
            raw_event TEXT
        )
    """)

    conn.commit()
    conn.close()
    print("SSHCPS Event Database Initialized")

if __name__ == "__main__":
    initialize_database()
