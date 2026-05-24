import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import os

print("Training Final Isolation Forest Model (8 Features)...")

# Load the new high-quality baseline
df = pd.read_csv("datasets/processed/baseline_live_new.csv")

print(f"Loaded {len(df):,} samples")
print(f"Features: {list(df.columns)}")

X = df.values

# Scale
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# Train
model = IsolationForest(
    n_estimators=300,
    contamination=0.035, 
    random_state=42,
    max_samples=1024
)

model.fit(X_scaled)

# Save
os.makedirs("models", exist_ok=True)
joblib.dump(model, "models/live_isolation_forest.pkl")
joblib.dump(scaler, "models/live_scaler.pkl")

print("\n Final Model Trained Successfully!")
print(f"   Samples used : {len(df):,}")
print(f"   Features     : 8")
print(f"   Model saved  : models/live_isolation_forest.pkl")
