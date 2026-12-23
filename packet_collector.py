from scapy.all import sniff, IP, IPv6, TCP, UDP
from datetime import datetime
import sqlite3
import time
from database_manager import connect as db_connect

DB_NAME = "/home/varun/SSHCPS/sshcps.db"
INTERFACE = ["lo", "eth0"]

def save_packet(packet):
    if TCP in packet and (packet[TCP].sport == 5001 or packet[TCP].dport == 5001):
        return

    if UDP in packet and (packet[UDP].sport == 5001 or packet[UDP].dport == 5001):
        return

    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        protocol = "IPv4"

    elif IPv6 in packet:
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst
        protocol = "IPv6"

    else:
        return

    source_port = None
    destination_port = None
    tcp_flags = None

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
        tcp_flags = str(packet[TCP].flags)

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    timestamp = datetime.now().isoformat()
    packet_size = len(packet)

    with db_connect(DB_NAME) as conn:

        conn.execute("""
            INSERT INTO security_events (
                timestamp, event_type, source_ip,
                severity, destination_ip, source_port,
                destination_port, protocol, packet_size,
                tcp_flags
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            timestamp, "PACKET", source_ip,
            "INFO", destination_ip, source_port,
            destination_port, protocol, packet_size,
            tcp_flags
        ))

        conn.commit()

    print({
        "timestamp": timestamp,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "packet_size": packet_size,
        "tcp_flags": tcp_flags
    })


if __name__ == "__main__":
    from scapy.all import AsyncSniffer

    print("SSHCPS Packet Collector Started...")
    print("Monitoring interfaces:", INTERFACE)

    sniffers = []

    for interface in INTERFACE:
        sniffer = AsyncSniffer(
            iface=interface,
            filter="not port 5001",
            prn=save_packet,
            store=False
        )
        sniffer.start()
        sniffers.append(sniffer)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        for sniffer in sniffers:
            sniffer.stop()
