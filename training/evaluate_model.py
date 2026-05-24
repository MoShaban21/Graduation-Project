import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import matplotlib.pyplot as plt
import seaborn as sns
import os

class ModelEvaluator:
    def __init__(self):
        self.model_path = "models/live_isolation_forest.pkl"
        self.scaler_path = "models/live_scaler.pkl"
        
        self.model = joblib.load(self.model_path)
        self.scaler = joblib.load(self.scaler_path)
        
        print("Model and Scaler loaded successfully for evaluation.")

    def evaluate(self, test_file="datasets/processed/test_data.csv"):
        if not os.path.exists(test_file):
            print(f"Test file not found: {test_file}")
            print("   Please create a test dataset first.")
            return None
            
        df = pd.read_csv(test_file)
        feature_cols = ["syn_count", "bf_count", "unique_ports", "packet_rate",
                        "port_entropy", "avg_inter_arrival", "syn_ratio", "unique_ratio"]
        
        X = df[feature_cols].fillna(0).values
        y_true = df["label"].map({"normal": 0, "attack": 1}).values
        
        X_scaled = self.scaler.transform(X)
        y_pred = (self.model.predict(X_scaled) == -1).astype(int)
        
        # Calculate Metrics
        accuracy = accuracy_score(y_true, y_pred)
        precision = precision_score(y_true, y_pred, zero_division=0)
        recall = recall_score(y_true, y_pred, zero_division=0)
        f1 = f1_score(y_true, y_pred, zero_division=0)
        
        print("="*60)
        print("AI MODEL EVALUATION REPORT")
        print("="*60)
        print(f"Accuracy     : {accuracy:.1%}")
        print(f"Precision    : {precision:.1%}")
        print(f"Recall       : {recall:.1%}")
        print(f"F1-Score     : {f1:.3f}")
        print("="*60)
        
        # Confusion Matrix
        cm = confusion_matrix(y_true, y_pred)
        plt.figure(figsize=(6,5))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                    xticklabels=['Normal', 'Attack'],
                    yticklabels=['Normal', 'Attack'])
        plt.title('AI Confusion Matrix')
        plt.xlabel('Predicted')
        plt.ylabel('Actual')
        plt.savefig('evaluation_results/ai_confusion_matrix.png', dpi=150)
        plt.show()
        
        return {
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1": f1
        }

if __name__ == "__main__":
    evaluator = ModelEvaluator()
    evaluator.evaluate()
