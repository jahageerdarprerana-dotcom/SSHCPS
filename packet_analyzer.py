import sqlite3
import json
from collections import Counter

DB_NAME = "/home/varun/SSHCPS/sshcps.db"

def analyze_packets():

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT raw_event
        FROM security_events
        WHERE event_type = 'PACKET'
        ORDER BY id
    """)

    records = cursor.fetchall()
    conn.close()

    if not records:
        print("No packet records found.")
        return

    packets = [json.loads(row[0]) for row in records]

    protocols = Counter(p["protocol"] for p in packets)
    source_ips = Counter(p["source_ip"] for p in packets)
    destination_ports = Counter(
        p["destination_port"] for p in packets
    )

    total_bytes = sum(p["packet_size"] for p in packets)

    print("\nSSHCPS Packet Analysis")
    print("-" * 40)

    print("Total packets:", len(packets))
    print("Total captured bytes:", total_bytes)

    print("\nProtocol distribution:")
    for protocol, count in protocols.items():
        print(protocol, ":", count)

    print("\nTop source IP addresses:")
    for ip, count in source_ips.most_common(5):
        print(ip, ":", count)

    print("\nDestination ports:")
    for port, count in destination_ports.most_common(5):
        print(port, ":", count)


if __name__ == "__main__":
    analyze_packets()
