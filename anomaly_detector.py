import sqlite3
import numpy as np
import shap
from datetime import datetime
from collections import defaultdict
from sklearn.ensemble import IsolationForest

DB_NAME = "/home/varun/SSHCPS/sshcps.db"

FEATURE_NAMES = [
    "total_requests",
    "get_requests",
    "post_requests",
    "failed_requests",
    "unique_endpoints"
]

def detect_anomalies():

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT timestamp, source_ip, method, endpoint, status_code
        FROM security_events
        WHERE event_type = 'TRAFFIC'
        ORDER BY timestamp
    """)

    records = cursor.fetchall()
    conn.close()

    windows = defaultdict(list)

    for record in records:
        timestamp, ip, method, endpoint, status = record
        seconds = datetime.fromisoformat(timestamp).timestamp()
        window = int(seconds // 10)
        windows[(ip, window)].append(record)

    features = []
    labels = []

    for (ip, window), requests in windows.items():

        total = len(requests)
        get_count = sum(r[2] == "GET" for r in requests)
        post_count = sum(r[2] == "POST" for r in requests)
        failed = sum(r[4] >= 400 for r in requests)
        unique_endpoints = len(set(r[3] for r in requests))

        features.append([
            total, get_count, post_count, failed, unique_endpoints
        ])

        labels.append((ip, window))

    print("\nSSHCPS Isolation Forest + SHAP")
    print("-" * 45)
    print("Traffic windows:", len(features))

    if len(features) < 5:
        print("Not enough traffic windows. Collect more traffic.")
        return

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

    for i, (label, prediction, score) in enumerate(
        zip(labels, predictions, scores)
    ):

        status = "NORMAL" if prediction == 1 else "ANOMALY"

        print("\nSource IP:", label[0])
        print("Traffic window:", label[1])
        print("Requests:", int(X[i][0]))
        print("Anomaly result:", status)
        print("Anomaly score:", round(float(score), 4))

        contributions = sorted(
            zip(FEATURE_NAMES, shap_values.values[i]),
            key=lambda item: abs(item[1]),
            reverse=True
        )

        print("Top SHAP contributing features:")

        for name, value in contributions[:3]:
            print(f"  {name}: {value:.4f}")


if __name__ == "__main__":
    detect_anomalies()
