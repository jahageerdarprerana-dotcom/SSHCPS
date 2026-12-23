import urllib.request
import urllib.parse
import urllib.error
import sqlite3
import time
from datetime import datetime

TARGET = "http://localhost"
DB_NAME = "/home/varun/SSHCPS/sshcps.db"

tests = [
    {"name": "Normal Traffic", "path": "/", "data": None},
    {"name": "Normal Login", "path": "/login", "data": {
        "username": "testuser", "password": "test123"}},
    {"name": "XSS Attack", "path": "/login", "data": {
        "username": "<script>alert(1)</script>", "password": "test"}},
    {"name": "SQL Injection", "path": "/login", "data": {
        "username": "' OR '1'='1", "password": "test"}},
    {"name": "Path Traversal", "path": "/../../etc/passwd", "data": None}
]


def save_result(name, path, status, result):
    conn = sqlite3.connect(DB_NAME, timeout=10)
    conn.execute("""
        INSERT INTO attack_simulations
        (timestamp, attack_name, target, http_status, result)
        VALUES (?, ?, ?, ?, ?)
    """, (datetime.now().isoformat(), name, path, status, result))
    conn.commit()
    conn.close()


def send_test(test):
    url = TARGET + test["path"]

    try:
        if test["data"]:
            encoded = urllib.parse.urlencode(test["data"]).encode()
            request = urllib.request.Request(
                url, data=encoded,
                headers={"Content-Type": "application/x-www-form-urlencoded"}
            )
        else:
            request = urllib.request.Request(url)

        with urllib.request.urlopen(request, timeout=5) as response:
            status = response.status

    except urllib.error.HTTPError as error:
        status = error.code

    except Exception as error:
        print(f"{test['name']}: ERROR - {error}")
        return

    if status == 403:
        result = "BLOCKED"
    elif status >= 400:
        result = "REJECTED"
    else:
        result = "ALLOWED"

    save_result(test["name"], test["path"], status, result)
    print(f"{test['name']:<20} HTTP {status} - {result}")


print("\n================================")
print(" SSHCPS ATTACK SIMULATION ENGINE")
print("================================\n")

for test in tests:
    send_test(test)
    time.sleep(1)

print("\nAttack simulation completed.")
