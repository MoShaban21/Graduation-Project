import joblib
import pandas as pd

print("Verifying Model Integration Readiness...\n")

model = joblib.load("models/live_isolation_forest.pkl")
scaler = joblib.load("models/live_scaler.pkl")

print(f"Model loaded successfully")
print(f"   Type: {type(model).__name__}")
print(f"   n_estimators: {model.n_estimators}")
print(f"   contamination: {model.contamination}\n")

print(f"Scaler loaded (mean of first 4 features):")
print(scaler.mean_.round(4))
