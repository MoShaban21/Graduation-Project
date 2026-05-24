"""
logger.py — State-Tracker Log

Maintains logs.txt as a *current-state* file, not an event history.
Each (src, attack_type) group occupies exactly ONE line in the file.
When severity escalates, that line is overwritten in place.

Behaviour:
  Attack starts  → LOW written
  Attack continues → line overwritten with MEDIUM
  Attack persists  → line overwritten with HIGH

The file always reflects the *latest* severity per attack group.
"""

import os
import time


class Logger:
    def __init__(self, filename: str = "logs.txt"):
        self.filename = filename
        # In-memory index: (src, attack_type) → line content
        self._state: dict[tuple, str] = {}
        # On startup, load any existing log so we don't lose prior state
        self._load()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def write(self, attack_type: str, severity: str, src: str, proto: str, count: int):
        """Write alert to log file"""
        try:
            os.makedirs("logs", exist_ok=True)
            log_file = "logs/ids_alerts.log"
            
            with open(log_file, "a") as f:
                f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] ")
                f.write(f"[{severity}] {attack_type} | ")
                f.write(f"Source: {src} | Proto: {proto} | Count: {count}\n")
                
            print(f"[LOG] Alert saved to logs/ids_alerts.log")
        except Exception as e:
            print(f"[LOG ERROR] {e}")

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _format_line(
        self,
        attack_type: str,
        severity: str,
        src: str,
        proto: str,
        count: int,
    ) -> str:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        return (
            f"{ts} | {attack_type:<15} | {severity:<6} | "
            f"SRC={src:<15} | {proto} | Count={count}"
        )

    def _flush(self) -> None:
        """Rewrite the entire log file with current in-memory state."""
        lines = list(self._state.values())
        with open(self.filename, "w") as f:
            f.write("\n".join(lines))
            if lines:
                f.write("\n")

    def _load(self) -> None:
        """Parse an existing log file into in-memory state (best-effort)."""
        if not os.path.exists(self.filename):
            return
        with open(self.filename, "r") as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue
                # Format: "TIMESTAMP | ATTACK_TYPE | SEVERITY | SRC=IP | PROTO | Count=N"
                parts = [p.strip() for p in line.split("|")]
                if len(parts) < 5:
                    continue
                try:
                    attack_type = parts[1].strip()
                    src_part    = parts[3].strip()          # "SRC=10.0.0.1"
                    src         = src_part.split("=", 1)[1] if "=" in src_part else src_part
                    key         = (src, attack_type)
                    self._state[key] = line
                except (IndexError, ValueError):
                    continue  # skip malformed lines silently
