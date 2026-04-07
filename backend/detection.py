import json
import re
import os
from typing import List, Dict

class DetectionEngine:
    def __init__(self, rules_path: str = "rules/default_rules.json"):
        self.rules = self.load_rules(rules_path)

    def load_rules(self, rules_path: str) -> List[Dict]:
        if not os.path.exists(rules_path):
            return []
        try:
            with open(rules_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading rules: {e}")
            return []

    def analyze(self, message: str) -> List[Dict]:
        alerts = []
        for rule in self.rules:
            # Naive string matching check alongside regex for performance
            try:
                if re.search(rule['pattern'], message, re.IGNORECASE):
                    alerts.append({
                        "rule_name": rule['name'],
                        "severity": rule['severity'],
                        "description": rule['description'],
                        "mitre_tactic": rule.get('mitre_tactic', 'Unknown'),
                        "mitre_id": rule.get('mitre_id', 'Unknown')
                    })
            except re.error:
                continue
        return alerts

detection_engine = DetectionEngine()
