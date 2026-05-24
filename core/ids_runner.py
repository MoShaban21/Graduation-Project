"""
ids_runner.py — IDS Entry Point (unchanged from original)

Wires all components together and starts packet sniffing.
"""

from scapy.all import sniff
from scapy.layers.inet import IP, TCP

from core.ids import IDS
from core.tracker import Tracker
from core.aggregator import Aggregator
from core.detector import Detector
from core.alert_manager import AlertManager
from core.filters import is_syn
from ai.feature_extractor import FeatureExtractor
from ai.anomaly_detector  import AnomalyDetector

# ======================
# INIT COMPONENTS
# ======================
tracker       = Tracker()
aggregator    = Aggregator()
detector      = Detector()
alert_manager = AlertManager()
ids           = IDS(tracker, aggregator, detector, alert_manager)
ids.feature_extractor = FeatureExtractor()
ids.anomaly_detector  = AnomalyDetector()  # loads saved model

# ======================
# PACKET HANDLER
# ======================
def scapy_handler(pkt):
    if not pkt.haslayer(IP):
        return
    if not pkt.haslayer(TCP):
        return

    ip  = pkt[IP]
    tcp = pkt[TCP]

    flags = tcp.sprintf("%TCP.flags%")
    print(f"{ip.src} -> {ip.dst}:{tcp.dport} {flags}")

    # Only process SYN packets; ignore responses (RA / SA / ACK)
    if not is_syn(tcp):
        return

    packet = {
        "src":    ip.src,
        "dst":    ip.dst,
        "port":   tcp.dport,
        "proto":  "TCP",
        "flags":  flags,
        "is_syn": True,
    }
    ids.process_packet(packet)


# ======================
# START IDS
# ======================
print("IDS Started...")
sniff(prn=scapy_handler, store=False)
