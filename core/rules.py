"""
rules.py — Rule-Based Detection System
Each attack type is an independent, self-contained rule class.
New rules can be added by subclassing BaseRule and registering in RULE_REGISTRY.
"""

from abc import ABC, abstractmethod


# ===========================================================================
# BASE RULE
# ===========================================================================

class BaseRule(ABC):
    """
    Abstract base for all detection rules.
    Subclasses define: name, thresholds, and the evaluate() method.
    """

    name: str = ""  # e.g. "SYN_FLOOD"

    # Ordered list of (threshold, severity) tuples — ascending order
    thresholds: list = []

    def evaluate(self, count: int) -> str | None:
        """
        Given a packet count (or unique-port count), return the matching
        severity string ("LOW" / "MEDIUM" / "HIGH") or None if below all thresholds.
        The highest matched threshold wins.
        """
        matched = None
        for threshold, severity in self.thresholds:
            if count >= threshold:
                matched = severity
        return matched

    def __repr__(self):
        return f"<Rule: {self.name}>"


# ===========================================================================
# CONCRETE RULES
# ===========================================================================

class SynFloodRule(BaseRule):
    name = "SYN_FLOOD"
    thresholds = [
        (20,  "LOW"),
        (50,  "MEDIUM"),
        (100, "HIGH"),
    ]


class PortScanRule(BaseRule):
    name = "PORT_SCAN"
    thresholds = [
        (10, "LOW"),
        (30, "MEDIUM"),
        (50, "HIGH"),
    ]


class BruteForceRule(BaseRule):
    name = "BRUTE_FORCE"
    thresholds = [
        (5,  "LOW"),
        (10, "MEDIUM"),
        (20, "HIGH"),
    ]


# ===========================================================================
# RULE REGISTRY
# ===========================================================================
# Maps attack_type string → rule instance.
# To add a new rule: create a subclass above, then add it here.

RULE_REGISTRY: dict[str, BaseRule] = {
    rule.name: rule
    for rule in [
        SynFloodRule(),
        PortScanRule(),
        BruteForceRule(),
    ]
}
