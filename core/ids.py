"""
ids.py — IDS Main Controller
Orchestrates: Tracker → Aggregator → Detector → AlertManager.
"""

import time

class IDS:
    def __init__(self, tracker, aggregator, detector, alert_manager):
        self.tracker = tracker
        self.aggregator = aggregator
        self.detector = detector
        self.alert_manager = alert_manager
        
        # AI Components
        from ai.feature_extractor import FeatureExtractor
        from ai.anomaly_detector import AnomalyDetector
        self.feature_extractor = FeatureExtractor()
        self.anomaly_detector = AnomalyDetector()

    def process_packet(self, packet: dict):
        src = packet.get("src")
        proto = packet.get("proto", "TCP")
        port = packet.get("port")
        is_syn = packet.get("is_syn", False)

        # =========================
        # Extract Packet Size
        # =========================
        pkt_size = packet.get("size") or packet.get("len") or packet.get("length") or 0
        # Fallback realistic size
        if pkt_size == 0:
            pkt_size = 66 if is_syn else 300

        # =========================
        # SMART CLASSIFICATION
        # =========================
        if port == 22 and is_syn:
            attack_type = "BRUTE_FORCE"
        elif is_syn:
            attack_type = "SYN_FLOOD"
        else:
            attack_type = "PORT_SCAN"

        # =========================
        # UPDATE TRACKER (with size)
        # =========================
        self.tracker.add({
            "src": src,
            "type": attack_type,
            "port": port,
            "time": time.time(),
            "size": pkt_size
        })

        self.tracker.cleanup(10)

        # =========================
        # AGGREGATION
        # =========================
        if attack_type == "SYN_FLOOD":
            timestamps = self.tracker.get(src, attack_type)
            count = self.aggregator.aggregate(timestamps)
        elif attack_type == "PORT_SCAN":
            count = self.tracker.get_unique_ports(src)
        elif attack_type == "BRUTE_FORCE":
            timestamps = self.tracker.get(src, attack_type)
            count = self.aggregator.aggregate(timestamps)
        else:
            return

        # =========================
        # DETECTION (raw severity)
        # =========================
        raw_severity = self.detector.detect(attack_type, count, src_ip=src)
        if not raw_severity:
            return

        # =========================
        # SEVERITY ESCALATION
        # =========================
        effective_severity = self.alert_manager.resolve_severity(
            src, attack_type, raw_severity
        )

        # =========================
        # COOLDOWN GATE
        # =========================
        if not self.alert_manager.should_alert(src, attack_type, effective_severity):
            return

        # =========================
        # ALERT
        # =========================
        msg = self.alert_manager.format(
            attack_type,
            effective_severity,
            src,
            proto,
            count,
        )
        self.alert_manager.send(msg)
       
        # === AI-BASED ANOMALY DETECTION ===
        if hasattr(self, "anomaly_detector") and self.anomaly_detector is not None:
            features = self.feature_extractor.extract(src, self.tracker, self.aggregator)
            result = self.anomaly_detector.score(features)
            if result["is_anomaly"]:
                if self.alert_manager.should_alert(src, "AI_ANOMALY", result["severity"]):
                    msg = self.alert_manager.format(
                        "AI_ANOMALY",
                        result["severity"],
                        src,
                        proto,
                        count
                    )
                    msg["ai_score"] = result["score"]
                    self.alert_manager.send(msg)
