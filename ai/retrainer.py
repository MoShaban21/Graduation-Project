import json
import os
import time
import datetime
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

class Retrainer:
    def __init__(self):
        self.model_path = "models/live_isolation_forest.pkl"
        self.scaler_path = "models/live_scaler.pkl"
        self.baseline_path = "datasets/processed/baseline_live.csv"
        self.feedback_path = "feedback/feedback.json"
        self.checkpoint_path = "feedback/retrain_checkpoint.json"
        
      
        self.NEW_FEEDBACK_NEEDED = 12     # NO. of Feedback needed
        self.MIN_MINUTES_BETWEEN = 3      # the duration between each feedback NO.

    def _load_checkpoint(self):

        default = {"last_count": 0, "last_time": 0}
        if not os.path.exists(self.checkpoint_path):
            return default
        try:
            with open(self.checkpoint_path) as f:
                return json.load(f)
        except:
            return default

    def _save_checkpoint(self, total_entries):
     
        os.makedirs("feedback", exist_ok=True)
        checkpoint = {
            "last_count": total_entries,
            "last_time": time.time()
        }
        with open(self.checkpoint_path, "w") as f:
            json.dump(checkpoint, f, indent=2)
        print(f"[Checkpoint] Saved - {total_entries} total feedback entries")

    def should_retrain(self):
     
        # Get Feedback
        if not os.path.exists(self.feedback_path):
            return False
        try:
            with open(self.feedback_path) as f:
                feedback = json.load(f)
        except:
            return False

        checkpoint = self._load_checkpoint()
        current_total = len(feedback)
        new_entries = current_total - checkpoint["last_count"]
        minutes_since = (time.time() - checkpoint["last_time"]) / 60

        print(f"[Retrainer] New feedback since last retrain: {new_entries}/{self.NEW_FEEDBACK_NEEDED}")
        print(f"[Retrainer] Minutes since last retrain: {minutes_since:.1f}")

        # Time Condition 
        if minutes_since < self.MIN_MINUTES_BETWEEN:
            print(f"[Retrainer] Too soon. Waiting {self.MIN_MINUTES_BETWEEN} minutes between retrains.")
            return False

        # NO. condition
        if new_entries >= self.NEW_FEEDBACK_NEEDED:
            print(f"[Retrainer] Enough new feedback! Starting retraining...")
            return True

        return False

    def retrain(self, auto=False):
        print("Starting Retraining with Feedback..." + (" (Auto Mode)" if auto else ""))

        # Load Baseline
        if os.path.exists(self.baseline_path):
            df = pd.read_csv(self.baseline_path)
            feature_cols = ["syn_count", "bf_count", "unique_ports", "packet_rate",
                            "port_entropy", "avg_inter_arrival", "syn_ratio", "unique_ratio"]
            for col in feature_cols:
                if col not in df.columns:
                    df[col] = 0.0
            X = df[feature_cols].fillna(0).values
            print(f"Loaded {len(X)} baseline samples")
        else:
            X = np.zeros((100, 8))

        # Load Feedback
        feedback_count = 0
        if os.path.exists(self.feedback_path):
            try:
                with open(self.feedback_path) as f:
                    feedback = json.load(f)
                
                fp_rows = []
                for entry in feedback:
                    if entry.get("action") in ("false_positive", "safe", "block"):
                        if "features" in entry:
                            feat = entry["features"]
                            row = [
                                feat.get("syn_count", 0),
                                feat.get("bf_count", 0),
                                feat.get("unique_ports", 0),
                                feat.get("packet_rate", 0),
                                feat.get("port_entropy", 0),
                                feat.get("avg_inter_arrival", 5.0),
                                feat.get("syn_ratio", 0),
                                feat.get("unique_ratio", 0)
                            ]
                            fp_rows.append(row)
                            feedback_count += 1
                
                if fp_rows:
                    fp_array = np.array(fp_rows)
                    fp_array = np.repeat(fp_array, 5, axis=0)  
                    X = np.vstack([X, fp_array])
            except Exception as e:
                print(f"Warning: Feedback error {e}")

        # Retrain
        print(f"Training on total {len(X)} samples...")
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)
        
        model = IsolationForest(
            n_estimators=300,
            contamination=0.04,
            random_state=42,
            n_jobs=-1
        )
        model.fit(X_scaled)

        # Save Model
        joblib.dump(model, self.model_path)
        joblib.dump(scaler, self.scaler_path)

        # Backup
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M")
        backup_path = f"models/live_isolation_forest_{timestamp}.pkl"
        joblib.dump(model, backup_path)

        # Save Checkpoint
        self._save_checkpoint(len(feedback) if 'feedback' in locals() else 0)

        print("Retraining Completed Successfully!")
        print(f"   Total samples used: {len(X)}")
        print(f"   Feedback used: {feedback_count}")
        print(f"   Backup saved: {backup_path}")
