import joblib
import pandas as pd
import numpy as np
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import matplotlib.pyplot as plt
import seaborn as sns

class FinalKDDEvaluator:
    def __init__(self):
        self.model = joblib.load("models/live_isolation_forest.pkl")
        self.scaler = joblib.load("models/live_scaler.pkl")
        self.feature_cols = joblib.load("models/feature_cols.pkl")
        self.best_threshold = 0.02

    def map_kdd_to_features(self, df):
        mapped = pd.DataFrame()
        mapped['syn_count']       = df['count'].fillna(0).astype(int)
        mapped['bf_count']        = df['num_failed_logins'].fillna(0).astype(int)
        mapped['unique_ports']    = df['dst_host_srv_count'].fillna(0).astype(int)
        mapped['packet_rate']     = df['count'].fillna(0).astype(float) * 1.5
        mapped['port_entropy']    = (df['diff_srv_rate'] * 8).fillna(0)
        mapped['avg_inter_arrival']= 1.0 / (df['count'].fillna(1) + 1)
        mapped['syn_ratio']       = df['serror_rate'].fillna(0)
        mapped['unique_ratio']    = df['diff_srv_rate'].fillna(0)
        mapped['avg_packet_size'] = (df['src_bytes'] + df['dst_bytes']).fillna(0) / (df['count'].fillna(1) + 1)
        
        return mapped[self.feature_cols]

    def evaluate(self):
        df = pd.read_csv("datasets/processed/test_data_mixed.csv")
        y_true = (df["label"] != 0).astype(int)
        
        X = self.map_kdd_to_features(df).values
        X_scaled = self.scaler.transform(X)
        
        scores = self.model.decision_function(X_scaled)
        y_pred = (scores < self.best_threshold).astype(int)
        
        acc = accuracy_score(y_true, y_pred)
        prec = precision_score(y_true, y_pred, zero_division=0)
        rec = recall_score(y_true, y_pred, zero_division=0)
        f1 = f1_score(y_true, y_pred, zero_division=0)
        
        print("\n" + "="*75)
        print("FINAL AI MODEL EVALUATION - KDD")
        print("="*75)
        print(f"Best Threshold : {self.best_threshold}")
        print(f"Accuracy       : {acc:.1%}")
        print(f"Precision      : {prec:.1%}")
        print(f"Recall         : {rec:.1%}")
        print(f"F1-Score       : {f1:.3f}")
        print("="*75)

        # Confusion Matrix
        cm = confusion_matrix(y_true, y_pred)
        plt.figure(figsize=(7,6))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                    xticklabels=['Normal', 'Attack'],
                    yticklabels=['Normal', 'Attack'])
        plt.title('Final AI Confusion Matrix (KDD)')
        plt.savefig('evaluation_results/ai_final_kdd_confusion.png')
        plt.show()

if __name__ == "__main__":
    evaluator = FinalKDDEvaluator()
    evaluator.evaluate()
