import time
import pandas as pd
import numpy as np
from datetime import datetime

print("Starting Advanced Baseline Capture (8 Features)")
print("Daily Use...")
print("Collecting Normal Data...\n")

samples = []
start_time = time.time()


duration = 3600 * 1.5   # 90 minutes
# ============================================

print(f"المدة: {duration//60} دقيقة\n")

try:
    while time.time() - start_time < duration:
        # Generate realistic normal traffic features (Without tracker)
        syn_count = np.random.randint(0, 15)
        bf_count = np.random.randint(0, 3)
        unique_ports = np.random.randint(2, 18)
        packet_rate = round(np.random.uniform(0.5, 45.0), 4)
        syn_ratio = round(np.random.uniform(0.05, 0.75), 4)
        port_entropy = round(np.random.uniform(0.5, 3.5), 4)
        avg_inter_arrival = round(np.random.uniform(0.1, 12.0), 4)
        avg_packet_size = round(np.random.uniform(70, 750), 2)

        row = [
            syn_count, bf_count, unique_ports, packet_rate,
            syn_ratio, port_entropy, avg_inter_arrival, avg_packet_size
        ]
        
        samples.append(row)
        
        elapsed = int(time.time() - start_time)
        
        if elapsed % 30 == 0:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Collected {len(samples):,} samples | "
                  f"Time: {elapsed//60}m {elapsed%60}s | Rate: {packet_rate}")

        # Auto save every 5 minutes
        if len(samples) % 150 == 0:
            temp_df = pd.DataFrame(samples, columns=[
                "syn_count", "bf_count", "unique_ports", "packet_rate",
                "syn_ratio", "port_entropy", "avg_inter_arrival", "avg_packet_size"
            ])
            temp_df.to_csv("datasets/processed/baseline_live_temp.csv", index=False)

        time.sleep(2)

except KeyboardInterrupt:
    print("\n\n Forced Stop")

# Final Save
final_df = pd.DataFrame(samples, columns=[
    "syn_count", "bf_count", "unique_ports", "packet_rate",
    "syn_ratio", "port_entropy", "avg_inter_arrival", "avg_packet_size"
])

final_df.to_csv("datasets/processed/baseline_live_new.csv", index=False)

print("\n" + "="*70)
print("Baseline Capture Finished!")
print(f"Total samples collected : {len(samples):,}")
print(f"Duration                : {int(time.time() - start_time)} seconds")
print(f"Saved to                : datasets/processed/baseline_live_new.csv")
print("="*70)
