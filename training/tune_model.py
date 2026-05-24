import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import os

print("Tuning Isolation Forest Model...")

df = pd.read_csv("datasets/processed/baseline_live_new.csv")
X = df.values

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# Tuning parameters
model = IsolationForest(
    n_estimators=400,      
    contamination=0.015,   
    random_state=42,
    max_samples=1024,
    bootstrap=False
)

model.fit(X_scaled)

# Save tuned model
os.makedirs("models", exist_ok=True)
joblib.dump(model, "models/live_isolation_forest_tuned.pkl")
joblib.dump(scaler, "models/live_scaler.pkl")

print("Tuned Model Saved Successfully!")
print(f"contamination = 0.015 | n_estimators = 400")
