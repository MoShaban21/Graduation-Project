import joblib
import pandas as pd
import numpy as np
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import matplotlib.pyplot as plt
import seaborn as sns
import sys, os
sys.path.append('.')

from ai.feature_extractor import FeatureExtractor
from core.tracker import Tracker
from core.aggregator import Aggregator

class FinalAIEvaluator:
    def __init__(self):
        self.model = joblib.load("models/live_isolation_forest.pkl")
        self.scaler = joblib.load("models/live_scaler.pkl")
        self.feature_cols = joblib.load("models/feature_cols.pkl")
        
        self.extractor = FeatureExtractor()
        self.tracker = Tracker()
        self.aggregator = Aggregator()
        print("Loaded successfully.")

    def evaluate(self, test_csv="datasets/processed/test_data_mixed.csv"):
        df = pd.read_csv(test_csv)
        y_true = (df["label"] != 0).astype(int)
        y_pred = []
        scores = []
        temp_file = "datasets/processed/temp_single.csv"

        for _, row in df.iterrows():
            single_df = pd.DataFrame([row])
            single_df.to_csv(temp_file, index=False)
            
            result = self.extractor.extract(temp_file, self.tracker, self.aggregator)
            feat_df = pd.DataFrame([result]) if isinstance(result, dict) else pd.DataFrame(result)
            
            X = feat_df[self.feature_cols].fillna(0).values
            X_scaled = self.scaler.transform(X)
            
            score = self.model.decision_function(X_scaled)[0]
            scores.append(score)
            pred = 1 if score < 0 else 0    
            y_pred.append(pred)

        y_pred = np.array(y_pred)
        scores = np.array(scores)

        # Metrics
        acc = accuracy_score(y_true, y_pred)
        prec = precision_score(y_true, y_pred, zero_division=0)
        rec = recall_score(y_true, y_pred, zero_division=0)
        f1 = f1_score(y_true, y_pred, zero_division=0)

        print("\n" + "="*70)
        print("AI EVALUATION RESULTS")
        print("="*70)
        print(f"Accuracy  : {acc:.1%}")
        print(f"Precision : {prec:.1%}")
        print(f"Recall    : {rec:.1%}")
        print(f"F1-Score  : {f1:.3f}")
        print(f"Avg Score : {scores.mean():.4f} | Min: {scores.min():.4f} | Max: {scores.max():.4f}")
        print("="*70)

        cm = confusion_matrix(y_true, y_pred)
        plt.figure(figsize=(7,6))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                    xticklabels=['Normal', 'Attack'],
                    yticklabels=['Normal', 'Attack'])
        plt.title('Confusion Matrix')
        plt.savefig('evaluation_results/ai_final_confusion_matrix.png')
        plt.show()

        if os.path.exists(temp_file):
            os.remove(temp_file)

if __name__ == "__main__":
    evaluator = FinalAIEvaluator()
    evaluator.evaluate()
