"""
severity_tracker.py — Per-Attack-Group Severity State Tracker

Tracks the current severity for every (src, attack_type) pair.
Severity only escalates (LOW → MEDIUM → HIGH) and never resets
unless the attack has been completely quiet for `reset_window` seconds.
"""

import time

# Escalation order (index = rank, higher index = more severe)
_LEVELS = ["LOW", "MEDIUM", "HIGH"]
_RANK   = {s: i for i, s in enumerate(_LEVELS)}


class SeverityTracker:
    """
    Keeps a severity state per (src, attack_type).

    Rules:
    - Severity can only move UP within an active attack window.
    - If no activity for `reset_window` seconds → state resets on next hit.
    - Callers get back the *effective* severity after potential escalation.
    """

    def __init__(self, reset_window: int = 30):
        """
        Args:
            reset_window: Seconds of silence before an attack group is
                          considered stopped and its severity resets.
        """
        self.reset_window = reset_window
        # key: (src, attack_type)
        # value: {"severity": str, "last_seen": float}
        self._state: dict[tuple, dict] = {}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def update(self, src: str, attack_type: str, new_severity: str) -> str:
        """
        Update severity for (src, attack_type) and return the effective
        current severity (never lower than the previous recorded one,
        unless the attack had stopped).

        Args:
            src:          Source IP.
            attack_type:  Rule name string (e.g. "SYN_FLOOD").
            new_severity: Severity just detected by the rule ("LOW" / "MEDIUM" / "HIGH").

        Returns:
            Effective severity string after escalation logic.
        """
        now  = time.time()
        key  = (src, attack_type)
        prev = self._state.get(key)

        # --- Attack stopped and restarted → full reset ---
        if prev and (now - prev["last_seen"] > self.reset_window):
            prev = None

        if prev is None:
            # First detection (or after reset)
            effective = new_severity
        else:
            # Only escalate, never de-escalate within an active window
            if _RANK[new_severity] > _RANK[prev["severity"]]:
                effective = new_severity
            else:
                effective = prev["severity"]

        self._state[key] = {"severity": effective, "last_seen": now}
        return effective

    def get(self, src: str, attack_type: str) -> str | None:
        """Return the current severity for a group, or None if unknown."""
        entry = self._state.get((src, attack_type))
        return entry["severity"] if entry else None

    def is_active(self, src: str, attack_type: str) -> bool:
        """True if the attack group is still within the active window."""
        entry = self._state.get((src, attack_type))
        if not entry:
            return False
        return (time.time() - entry["last_seen"]) <= self.reset_window

    def clear(self, src: str, attack_type: str) -> None:
        """Manually remove a group's state (e.g. for testing)."""
        self._state.pop((src, attack_type), None)
