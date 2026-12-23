from flask import Flask, request, jsonify
import sqlite3
import json
import secrets
import hmac
from pathlib import Path
from datetime import datetime
from database_manager import connect as db_connect

app = Flask(__name__)


DB_NAME = "/home/varun/SSHCPS/sshcps.db"
ENV_FILE = Path("/home/varun/SSHCPS/.env")


def get_ingest_key():
    for line in ENV_FILE.read_text().splitlines():
        if line.startswith("SSHCPS_PACKET_INGEST_KEY="):
            return line.split("=", 1)[1].strip()
    return ""


@app.route("/")
def home():
    return jsonify({
        "application": "SSHCPS Demo Web Application",
        "status": "running",
        "message": "Welcome to the protected application"
    })


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        data = request.get_json(silent=True) or request.form
        username = data.get("username", "")

        return jsonify({
            "status": "success",
            "message": "Login request received",
            "username": username
        })

    return jsonify({
        "message": "Login endpoint ready"
    })


@app.route("/api/data", methods=["GET"])
def get_data():
    return jsonify({
        "status": "success",
        "data": ["product1", "product2", "product3"]
    })


@app.route("/api/packet-ingest", methods=["POST"])
def packet_ingest():
    expected_key = get_ingest_key()
    supplied_key = request.headers.get("X-SSHCPS-Key", "")

    if not expected_key or not hmac.compare_digest(
        supplied_key, expected_key
    ):
        return jsonify({"status": "error", "message": "Unauthorized"}), 401

    data = request.get_json(silent=True)

    if not isinstance(data, dict) or not isinstance(data.get("packets"), list):
        return jsonify({
            "status": "error",
            "message": "Expected JSON containing a packets list"
        }), 400

    packets = data["packets"]

    if not packets or len(packets) > 500:
        return jsonify({
            "status": "error",
            "message": "Batch must contain between 1 and 500 packets"
        }), 400

    rows = []

    for packet in packets:
        if not isinstance(packet, dict):
            return jsonify({
                "status": "error",
                "message": "Invalid packet record"
            }), 400

        try:
            timestamp = str(packet.get("timestamp") or datetime.now().isoformat())
            source_ip = str(packet["source_ip"])
            destination_ip = str(packet["destination_ip"])
            protocol = str(packet["protocol"])
            packet_size = int(packet["packet_size"])

            source_port = packet.get("source_port")
            destination_port = packet.get("destination_port")
            tcp_flags = packet.get("tcp_flags")

            if source_port is not None:
                source_port = int(source_port)
            if destination_port is not None:
                destination_port = int(destination_port)

            if packet_size < 0:
                raise ValueError("Invalid packet size")

            raw_event = json.dumps(packet)

            rows.append((
                timestamp,
                "PACKET",
                source_ip,
                "INFO",
                destination_ip,
                source_port,
                destination_port,
                protocol,
                packet_size,
                str(tcp_flags) if tcp_flags is not None else None,
                raw_event
            ))

        except (KeyError, TypeError, ValueError):
            return jsonify({
                "status": "error",
                "message": "Malformed packet record"
            }), 400

    conn = db_connect(DB_NAME)

    try:
        conn.executemany("""
            INSERT INTO security_events (
                timestamp, event_type, source_ip, severity,
                destination_ip, source_port, destination_port,
                protocol, packet_size, tcp_flags, raw_event
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, rows)

        conn.commit()

    finally:
        conn.close()

    return jsonify({
        "status": "success",
        "received": len(rows),
        "stored": len(rows)
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
