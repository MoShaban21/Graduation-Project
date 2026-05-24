import time
import numpy as np
from collections import defaultdict, Counter

class FeatureExtractor:
    """
    Advanced Feature Extractor - 8 Features (with debug logging)
    """
    def extract(self, src: str, tracker, aggregator) -> dict:
        # Core features
        syn_timestamps = tracker.get(src, "SYN_FLOOD") or []
        bf_timestamps = tracker.get(src, "BRUTE_FORCE") or []
        
        syn_count = aggregator.aggregate(syn_timestamps)
        bf_count = aggregator.aggregate(bf_timestamps)
        unique_ports = tracker.get_unique_ports(src)

        if len(syn_timestamps) >= 2:
            time_span = max(syn_timestamps) - min(syn_timestamps)
            packet_rate = syn_count / time_span if time_span > 0 else float(syn_count)
        else:
            packet_rate = 0.0

        total_packets = tracker.get_total_packets(src) or max(syn_count + bf_count, 1)
        syn_ratio = syn_count / total_packets if total_packets > 0 else 0.0

        ports = tracker.get_ports(src)
        port_entropy = self._calculate_entropy(ports) if ports else 0.0

        avg_inter_arrival = self._avg_inter_arrival(syn_timestamps)
        avg_packet_size = tracker.get_avg_packet_size(src) or 0.0

        features = {
            "syn_count": int(syn_count),
            "bf_count": int(bf_count),
            "unique_ports": int(unique_ports),
            "packet_rate": round(packet_rate, 4),
            "syn_ratio": round(syn_ratio, 4),
            "port_entropy": round(port_entropy, 4),
            "avg_inter_arrival": round(avg_inter_arrival, 4),
            "avg_packet_size": round(avg_packet_size, 2),
        }

        # === Debug Logging ===
        if avg_packet_size > 0 or len(syn_timestamps) > 5:
            print(f"[DEBUG] Features for {src}: {features}")

        return features

    def _calculate_entropy(self, ports):
        if not ports:
            return 0.0
        counts = Counter(ports)
        probs = np.array(list(counts.values())) / len(ports)
        return -np.sum(probs * np.log2(probs + 1e-10))

    def _avg_inter_arrival(self, timestamps):
        if len(timestamps) < 2:
            return 0.0
        diffs = np.diff(sorted(timestamps))
        return float(np.mean(diffs))
