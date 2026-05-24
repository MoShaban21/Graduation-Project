import joblib
import numpy as np
import os

FEATURE_COLS = [
    "syn_count", "bf_count", "unique_ports", "packet_rate",
    "port_entropy", "avg_inter_arrival", "syn_ratio", "unique_ratio"
]

class AnomalyDetector:
    """
    Live Anomaly Detector with Persistence + Confidence Score
    """
    def __init__(self, 
                 model_path="models/live_isolation_forest.pkl",
                 scaler_path="models/live_scaler.pkl"):
        
        self.model_path = model_path
        self.scaler_path = scaler_path
        
        if not os.path.exists(model_path) or not os.path.exists(scaler_path):
            raise FileNotFoundError(f"Model or scaler not found.\nRun: python -m ai.retrainer")
        
        self.model = joblib.load(model_path)
        self.scaler = joblib.load(scaler_path)
        
        print(f"[AI] Anomaly detector loaded successfully (8 features)")
        print(f"     Model: {model_path}")

    def score(self, features: dict) -> dict:
        """
        Returns anomaly result with Confidence Score (0-100%)
        """
        try:
            # Prepare features
            row = np.array([[
                features.get("syn_count", 0),
                features.get("bf_count", 0),
                features.get("unique_ports", 0),
                features.get("packet_rate", 0.0),
                features.get("port_entropy", 0.0),
                features.get("avg_inter_arrival", 5.0),
                features.get("syn_ratio", 0.0),
                features.get("unique_ratio", 0.0)
            ]])
            
            row_scaled = self.scaler.transform(row)
            raw_score = self.model.score_samples(row_scaled)[0]   # Lower = more anomalous
            is_anomaly = self.model.predict(row_scaled)[0] == -1

            # Calculate Confidence Score (0-100%)
            confidence = max(0, min(100, int((raw_score + 0.78) * 135)))

            # Determine severity
            if confidence >= 78:
                severity = "HIGH"
            elif confidence >= 55:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            return {
                "is_anomaly": is_anomaly,
                "score": round(raw_score, 4),
                "confidence": confidence,           # ← Confidence Score
                "severity": severity if is_anomaly else "LOW",
            }

        except Exception as e:
            print(f"[AI] Scoring error: {e}")
            return {
                "is_anomaly": False,
                "score": 0.0,
                "confidence": 0,
                "severity": "LOW"
            }
