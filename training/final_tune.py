import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import os

print("Final Tuning of Isolation Forest...")

df = pd.read_csv("datasets/processed/baseline_live_new.csv")
X = df.values

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

model = IsolationForest(
    n_estimators=500,
    contamination=0.008,    
    random_state=42,
    max_samples=1024,
    bootstrap=True
)

model.fit(X_scaled)

joblib.dump(model, "models/live_isolation_forest_final.pkl")
joblib.dump(scaler, "models/live_scaler.pkl")

print("Final Tuned Model Saved!")
print("contamination = 0.008 | n_estimators = 500")
