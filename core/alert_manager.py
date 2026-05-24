"""
alert_manager.py — Alert Manager

Responsibilities:
  1. Cooldown gating — suppress duplicate alerts within `cooldown` seconds
     for the same (src, attack_type) pair (severity changes bypass the gate).
  2. Grouped, human-readable terminal output.
  3. Delegating persistent state logging to Logger.
  4. Integrating with SeverityTracker so severity only escalates.
"""

import json
import os
import time
from core.logger import Logger
from core.severity_tracker import SeverityTracker

# Severity display decorations
_SEVERITY_ICON = {
    "LOW": "🟡",
    "MEDIUM": "🟠",
    "HIGH": "🔴",
}


class AlertManager:
    def __init__(self, cooldown: int = 10, severity_reset_window: int = 30):
        """
        Args:
            cooldown:             Seconds before re-alerting the same group
                                  at the same severity level.
            severity_reset_window: Passed to SeverityTracker — seconds of
                                   silence before an attack group resets.
        """
        self.logger = Logger()
        self.severity_tracker = SeverityTracker(reset_window=severity_reset_window)
        self.cooldown = cooldown

        # Cooldown cache: (src, attack_type, severity) → last_alert_time
        self._cache: dict[tuple, float] = {}

    # ------------------------------------------------------------------
    # Cooldown gate
    # ------------------------------------------------------------------

    def should_alert(self, src: str, attack_type: str, severity: str) -> bool:
        """
        Return True if we should fire an alert for this group+severity combo.
        Severity escalations always pass through (new severity = new key).
        """
        now = time.time()
        key = (src, attack_type, severity)
        last = self._cache.get(key)
        if last is not None and (now - last) < self.cooldown:
            return False
        self._cache[key] = now
        return True

    # ------------------------------------------------------------------
    # Severity escalation (delegates to SeverityTracker)
    # ------------------------------------------------------------------

    def resolve_severity(self, src: str, attack_type: str, raw_severity: str) -> str:
        """
        Apply escalation logic and return the effective severity.
        The returned value is always >= the previously recorded severity
        for this group (within the active window).
        """
        return self.severity_tracker.update(src, attack_type, raw_severity)

    # ------------------------------------------------------------------
    # Formatting
    # ------------------------------------------------------------------

    def format(
        self,
        attack_type: str,
        severity: str,
        src: str,
        proto: str,
        count: int,
    ) -> dict:
        return {
            "attack_type": attack_type,
            "severity": severity,
            "src": src,
            "proto": proto,
            "count": count,
        }

    # ------------------------------------------------------------------
    # Output  (terminal + log file)
    # ------------------------------------------------------------------

    def send(self, msg: dict) -> None:
        """Print a grouped, human-readable alert and update the log file."""
        self._print_alert(msg)
        
        # Call Logger with correct 5 arguments
        self.logger.write(
            msg["attack_type"],
            msg["severity"],
            msg["src"],
            msg["proto"],
            msg["count"]
        )
        
        # Save to JSON for Dashboard
        self._save_alert(msg)

    def _print_alert(self, msg: dict) -> None:
        icon = _SEVERITY_ICON.get(msg["severity"], "⚪")
        atk_name = msg["attack_type"].replace("_", " ")

        print()
        print(f"[ATTACK TYPE: {atk_name}]")
        print(f"  Source IP        : {msg['src']}")
        print(f"  Protocol         : {msg['proto']}")
        print(f"  Packets Detected : {msg['count']}")
        print(f"  Severity         : {icon} {msg['severity']}")
        print("-" * 40)

    # ------------------------------------------------------------------
    # Save alert to JSON for Dashboard
    # ------------------------------------------------------------------
    def _save_alert(self, msg: dict) -> None:
        """Save alert to JSON file so the web dashboard can read it"""
        path = "feedback/alerts.json"
        os.makedirs("feedback", exist_ok=True)

        try:
            with open(path, "r") as f:
                alerts = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            alerts = []

        # Add the new alert
        alerts.append(
            {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "src": msg.get("src", "Unknown"),
                "attack_type": msg.get("attack_type", "Unknown"),
                "severity": msg.get("severity", "MEDIUM"),
                "count": msg.get("count", 1),
                "proto": msg.get("proto", "TCP"),
            }
        )

        # Keep only the last 200 alerts
        with open(path, "w") as f:
            json.dump(alerts[-200:], f, indent=2)

