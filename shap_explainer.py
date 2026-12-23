import numpy as np
import shap
from sklearn.ensemble import IsolationForest

# Sample traffic behaviour features
X = np.array([
    [1, 1, 0, 0, 1],
    [2, 2, 0, 0, 2],
    [1, 0, 1, 0, 1],
    [4, 4, 0, 0, 1],
    [6, 6, 0, 0, 1],
    [10, 8, 2, 3, 4],
    [15, 10, 5, 8, 6],
    [20, 12, 8, 10, 8]
])

feature_names = [
    "total_requests",
    "get_requests",
    "post_requests",
    "failed_requests",
    "unique_endpoints"
]

model = IsolationForest(
    n_estimators=100,
    contamination=0.15,
    random_state=42
)

model.fit(X)

explainer = shap.Explainer(
    model.decision_function,
    X,
    feature_names=feature_names
)

shap_values = explainer(X)

print("\nSSHCPS SHAP Explainability")
print("-" * 40)

for i in range(len(X)):
    print("\nTraffic Sample:", i + 1)
    print("Anomaly Score:", round(float(model.decision_function(X[i:i+1])[0]), 4))

    contributions = sorted(
        zip(feature_names, shap_values.values[i]),
        key=lambda item: abs(item[1]),
        reverse=True
    )

    print("Top contributing features:")
    for name, value in contributions[:3]:
        print(f"{name}: {value:.4f}")

