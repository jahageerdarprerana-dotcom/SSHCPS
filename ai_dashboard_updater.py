import sqlite3
import numpy as np
import shap
from datetime import datetime
from collections import defaultdict
from sklearn.ensemble import IsolationForest
from database_manager import connect as db_connect

DB_NAME = "/home/varun/SSHCPS/sshcps.db"

FEATURE_NAMES = [
    "total_requests",
    "get_requests",
    "post_requests",
    "failed_requests",
    "unique_endpoints",
    "threat_count",
    "high_severity_threats"
]


def update_ai_analysis():
    conn = db_connect(DB_NAME)
    try:
        cursor = conn.cursor()

        windows = defaultdict(lambda: {
            "traffic": [],
            "threats": []
        })

        cursor.execute("""
            SELECT timestamp, source_ip, method, endpoint, status_code
            FROM security_events
            WHERE event_type = 'TRAFFIC'
            AND source_ip IS NOT NULL
            AND TRIM(source_ip) != ''
        """)

        for timestamp, ip, method, endpoint, status in cursor.fetchall():
            window = int(datetime.fromisoformat(timestamp).timestamp() // 10)
            windows[(ip, window)]["traffic"].append(
                (method, endpoint, status)
            )

        cursor.execute("""
            SELECT timestamp, source_ip, severity
            FROM security_events
            WHERE event_type = 'THREAT'
            AND source_ip IS NOT NULL
            AND TRIM(source_ip) != ''
        """)

        for timestamp, ip, severity in cursor.fetchall():
            window = int(datetime.fromisoformat(timestamp).timestamp() // 10)
            windows[(ip, window)]["threats"].append(severity)

        if len(windows) < 5:
            print("Not enough traffic windows for AI analysis.")
            return

        features = []
        labels = []

        for (ip, window), data in windows.items():
            requests = data["traffic"]
            threats = data["threats"]

            features.append([
                len(requests),
                sum(r[0] == "GET" for r in requests),
                sum(r[0] == "POST" for r in requests),
                sum(r[2] >= 400 for r in requests if r[2] is not None),
                len(set(r[1] for r in requests)),
                len(threats),
                sum(s == "HIGH" for s in threats)
            ])

            labels.append((ip, window, len(threats)))

        X = np.array(features, dtype=float)

        model = IsolationForest(
            n_estimators=100,
            contamination=0.15,
            random_state=42
        )

        model.fit(X)

        predictions = model.predict(X)
        scores = model.decision_function(X)

        explainer = shap.Explainer(
            model.decision_function,
            X,
            feature_names=FEATURE_NAMES
        )

        shap_values = explainer(X)

        for i, (ip, window, threat_count) in enumerate(labels):

            decision = (
                "ANOMALY"
                if predictions[i] == -1 or threat_count > 0
                else "NORMAL"
            )

            contributions = sorted(
                zip(FEATURE_NAMES, shap_values.values[i]),
                key=lambda item: abs(item[1]),
                reverse=True
            )

            explanation = "; ".join(
                f"{name}: {value:.4f}"
                for name, value in contributions[:3]
            )

            if threat_count > 0:
                explanation += f"; confirmed_security_threats: {threat_count}"

            cursor.execute("""
                INSERT OR IGNORE INTO ai_analysis
                (timestamp, source_ip, anomaly_score, decision, explanation, window_id)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                datetime.now().isoformat(),
                ip,
                float(scores[i]),
                decision,
                explanation,
                window
            ))

            print(ip, decision, round(float(scores[i]), 4), "Threats:", threat_count)

        conn.commit()

        print("Threat-aware AI analysis saved to database.")
    finally:
        conn.close()


if __name__ == "__main__":
    update_ai_analysis()
