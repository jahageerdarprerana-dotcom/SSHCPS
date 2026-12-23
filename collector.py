import sqlite3
import json
import time
import re
from datetime import datetime
from database_manager import connect as db_connect

ACCESS_LOG = "/var/log/nginx/access.log"
DB_NAME = "/home/varun/SSHCPS/sshcps.db"

LOG_PATTERN = re.compile(
    r'(\S+) - - \[(.*?)\] "(\S+) (.*?) (\S+)" (\d+) (\d+) "(.*?)" "(.*?)"'
)

def collect_events():
    conn = db_connect(DB_NAME)
    cursor = conn.cursor()

    with open(ACCESS_LOG, "r") as log:
        log.seek(0, 2)
        print("SSHCPS Database Traffic Collector Started...")

        while True:
            line = log.readline()

            if not line:
                time.sleep(1)
                continue

            match = LOG_PATTERN.match(line)

            if match:
                status_code = int(match.group(6))
                event_type = "THREAT" if status_code == 429 else "TRAFFIC"
                severity = "HIGH" if status_code == 429 else "INFO"

                event = {
                    "timestamp": datetime.now().isoformat(),
                    "source_ip": match.group(1),
                    "method": match.group(3),
                    "endpoint": match.group(4),
                    "status_code": status_code
                }

                cursor.execute("""
                    INSERT INTO security_events
                    (timestamp, event_type, source_ip, method,
                     endpoint, status_code, severity, raw_event)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    event["timestamp"], event_type,
                    event["source_ip"], event["method"],
                    event["endpoint"], event["status_code"],
                    severity, json.dumps(event)
                ))

                conn.commit()
                print("Traffic event saved:", event)

if __name__ == "__main__":
    collect_events()
