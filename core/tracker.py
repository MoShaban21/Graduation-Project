"""
Tracker — Enhanced for 8-feature AI model
"""
import time
from collections import defaultdict

class Tracker:
    def __init__(self):
        # src -> attack_type -> list[timestamps]
        self.data = defaultdict(lambda: defaultdict(list))
        # src -> ports set
        self.port_history = defaultdict(set)
        # src -> port -> last timestamp
        self.port_time = defaultdict(lambda: defaultdict(float))
        # New: Total packets per source
        self.total_packets = defaultdict(int)
        # New: All packet sizes per source (for avg calculation)
        self.packet_sizes = defaultdict(list)

    def add(self, packet: dict) -> None:
        src = packet["src"]
        attack_type = packet["type"]
        ts = packet.get("time", time.time())
        port = packet.get("port")
        size = packet.get("size")          

        self.data[src][attack_type].append(ts)
        self.total_packets[src] += 1

        if size is not None and size > 0:
            self.packet_sizes[src].append(size)

        if port is not None:
            self.port_history[src].add(port)
            self.port_time[src][port] = ts

    def get(self, src: str, attack_type: str) -> list:
        return self.data[src][attack_type]

    def get_unique_ports(self, src: str) -> int:
        return len(self.port_history[src])

    # ==================== New Methods ====================
    def get_total_packets(self, src: str) -> int:
        return self.total_packets[src]

    def get_ports(self, src: str) -> list:
        """Return list of ports seen from this src"""
        return list(self.port_history[src])

    def get_avg_packet_size(self, src: str) -> float:
        sizes = self.packet_sizes[src]
        return sum(sizes) / len(sizes) if sizes else 0.0

    def cleanup(self, window: int = 10) -> None:
        now = time.time()
        for src in list(self.data.keys()):
            for attack_type in list(self.data[src].keys()):
                self.data[src][attack_type] = [
                    t for t in self.data[src][attack_type]
                    if now - t <= window
                ]
            if not self.data[src]:
                del self.data[src]

        # Cleanup ports
        for src in list(self.port_time.keys()):
            for port in list(self.port_time[src].keys()):
                if now - self.port_time[src][port] > window:
                    self.port_history[src].discard(port)
                    del self.port_time[src][port]

        # Optional: Cleanup old packet sizes (keep only recent)
       
