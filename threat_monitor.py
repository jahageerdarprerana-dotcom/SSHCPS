import sqlite3
import re
import time
from datetime import datetime
from database_manager import connect as db_connect

AUDIT_LOG = "/var/log/nginx/modsec_audit.log"
DB_NAME = "/home/varun/SSHCPS/sshcps.db"

def monitor_threats():
    conn = db_connect(DB_NAME)
    cursor = conn.cursor()

    print("SSHCPS Correlated Threat Monitor Started...")

    with open(AUDIT_LOG, "r") as log:
        log.seek(0, 2)
        transaction = []

        while True:
            line = log.readline()

            if not line:
                time.sleep(0.5)
                continue

            if re.match(r"---\S+---A--", line):
                transaction = [line]

            elif transaction:
                transaction.append(line)

                if re.match(r"---\S+---Z--", line):
                    block = "".join(transaction)

                    request_id_match = re.search(
                        r'\[unique_id "([^"]+)"\]', block
                    )
                    ip_match = re.search(
                        r'---\S+---A--\n.*?\]\s+\S+\s+(\S+)\s+\d+\s+\S+\s+\d+', block,
                        re.DOTALL
                    )
                    request_match = re.search(
                        r'---\S+---B--\n(\S+)\s+(\S+)\s+HTTP', block
                    )

                    request_section = re.search(
                        r'---\S+---B--\n(.*?)(?=\n---\S+---[A-Z]--)',
                        block,
                        re.DOTALL
                    )

                    host_match = re.search(
                        r'^Host:\s*([^\r\n]+)',
                        request_section.group(1) if request_section else "",
                        re.MULTILINE | re.IGNORECASE
                    )

                    application_host = (
                        host_match.group(1).strip().lower().split(":")[0]
                        if host_match else "unknown"
                    )

                    blocked = bool(
                        re.search(
                            r'ModSecurity:\s*Access denied with code 403\b',
                            block,
                            re.IGNORECASE
                        )
                    )

                    security_action = (
                        "BLOCKED" if blocked else "DETECTED"
                    )

                    if request_id_match and request_match:
                        request_id = request_id_match.group(1)
                        method = request_match.group(1)
                        endpoint = request_match.group(2)

                        client_ip = ip_match.group(1) if ip_match else None

                        alerts = re.finditer(
                            r'ModSecurity:.*?\[id "(\d+)"\].*?'
                            r'\[msg "([^"]+)"\]',
                            block
                        )

                        confirmed = False
                        for alert in alerts:
                            rule_id, message = alert.groups()
                            confirmed |= rule_id == "949110"

                            event = {
                                "timestamp": datetime.now().isoformat(),
                                "request_id": request_id,
                                "source_ip": client_ip,
                                "method": method,
                                "endpoint": endpoint,
                                "rule_id": rule_id,
                                "threat_message": message,
                                "application_host": application_host,
                                "security_action": security_action
                            }

                            cursor.execute("""
                                INSERT INTO security_events
                                (timestamp, event_type, source_ip, method,
                                 endpoint, rule_id, threat_message,
                                 severity, raw_event, request_id,
                                 application_host, security_action)
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """, (
                                event["timestamp"], "THREAT",
                                client_ip, method, endpoint,
                                rule_id, message, "HIGH",
                                str(event), request_id,
                                application_host, security_action
                            ))

                            conn.commit()
                            print("Correlated threat saved:", event)

                        if blocked and confirmed and request_section:
                            proofs = re.findall(
                                r"^X-SSHCPS-Session-Proof:[ \t]*([a-f0-9]{64})[ \t]*\r?$",
                                request_section.group(1), re.MULTILINE | re.IGNORECASE
                            )
                            if len(proofs) == 1:
                                try:
                                    from session_policy import verified_waf_block
                                    result = verified_waf_block(application_host, request_id, proofs[0])
                                    print("Verified session response:", result, flush=True)
                                except Exception as error:
                                    print("Session response failed:", type(error).__name__, flush=True)
                    transaction = []

if __name__ == "__main__":
    monitor_threats()
