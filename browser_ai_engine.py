import sqlite3
import numpy as np
import shap
from sklearn.ensemble import IsolationForest
from database_manager import connect as db_connect

DB_NAME = "sshcps.db"
MIN_BASELINE = 30
MAX_BASELINE = 300

FEATURES = [
    "request_count",
    "active_tab",
    "audio_activity"
]

def features(row):
    return [
        int(row["request_count"] or 0),
        int(row["tab_status"] == "ACTIVE"),
        int(row["audible"] or 0)
    ]

def analyse_browser_activity():
    conn = db_connect(DB_NAME, timeout=30)
    conn.row_factory = sqlite3.Row

    try:
        events = conn.execute("""
            SELECT b.* FROM browser_events b
            LEFT JOIN browser_ai_analysis a
                ON a.event_id = b.id
            WHERE b.event_type = 'TAB_ACTIVITY'
              AND a.event_id IS NULL
            ORDER BY b.id
            LIMIT 200
        """).fetchall()

        for event in events:
            history = conn.execute("""
                SELECT * FROM browser_events
                WHERE browser = ?
                  AND domain = ?
                  AND event_type = 'TAB_ACTIVITY'
                  AND id < ?
                ORDER BY id DESC
                LIMIT ?
            """, (
                event["browser"],
                event["domain"],
                event["id"],
                MAX_BASELINE
            )).fetchall()

            score = None

            if len(history) < MIN_BASELINE:
                decision = "LEARNING"
                status = "BASELINE_COLLECTION"
                explanation = (
                    f"Collecting normal behaviour: "
                    f"{len(history)}/{MIN_BASELINE} observations."
                )

            else:
                X = np.array(
                    [features(r) for r in history],
                    dtype=float
                )

                current = np.array(
                    [features(event)],
                    dtype=float
                )

                model = IsolationForest(
                    n_estimators=100,
                    contamination=0.05,
                    random_state=42,
                    n_jobs=1
                )

                model.fit(X)

                score = float(
                    model.decision_function(current)[0]
                )

                prediction = model.predict(current)[0]

                decision = (
                    "ANOMALY" if prediction == -1
                    else "NORMAL"
                )

                status = "MODEL_ACTIVE"

                try:
                    explainer = shap.TreeExplainer(model)
                    values = np.asarray(
                        explainer.shap_values(current)
                    ).reshape(-1)

                    ranked = np.argsort(
                        np.abs(values)
                    )[::-1]

                    factors = [
                        f"{FEATURES[i]}: {values[i]:+.4f}"
                        for i in ranked[:3]
                    ]

                    explanation = (
                        "Unusual browser behaviour. "
                        if decision == "ANOMALY"
                        else "Behaviour consistent with baseline. "
                    ) + "; ".join(factors)

                except Exception as error:
                    explanation = (
                        "Isolation Forest result; "
                        "SHAP explanation unavailable."
                    )
                    print("SHAP error:", error)

            conn.execute("""
                INSERT OR IGNORE INTO browser_ai_analysis
                (event_id, timestamp, browser, domain,
                 request_count, anomaly_score, decision,
                 explanation, model_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event["id"],
                event["timestamp"],
                event["browser"],
                event["domain"],
                event["request_count"],
                score,
                decision,
                explanation,
                status
            ))

            conn.commit()

            print(
                event["browser"],
                event["domain"],
                decision,
                explanation
            )

        print("Browser AI analysis completed.")

    finally:
        conn.close()

if __name__ == "__main__":
    analyse_browser_activity()
