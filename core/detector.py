"""
detector.py — Rule-Based Detector
Uses the RULE_REGISTRY from rules.py to evaluate packet counts against
each attack type's defined thresholds.
"""
from core.rules import RULE_REGISTRY
from ai.ip_whitelist import is_whitelisted  

class Detector:
    """
    Evaluates a metric value against the rule for the given attack type.
    Now respects IP Whitelist (trusted IPs will never trigger alerts).
    """
    def detect(self, attack_type: str, value: int, src_ip: str = None) -> str | None:
        """
        Args:
            attack_type: One of "SYN_FLOOD", "PORT_SCAN", "BRUTE_FORCE"
            value: The aggregated count to evaluate.
            src_ip: Source IP (new parameter for whitelist check)
        Returns:
            Severity string or None.
        """
        # === Whitelist Check ===
        if src_ip and is_whitelisted(src_ip):
            print(f"[Whitelist] IP {src_ip} is trusted → skipping alert for {attack_type}")
            return None  # No alert for whitelisted IPs

        # === Normal Rule Detection ===
        rule = RULE_REGISTRY.get(attack_type)
        if rule is None:
            return None

        return rule.evaluate(value)
