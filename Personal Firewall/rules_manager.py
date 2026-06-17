import json
import logging
import os

RULES_FILE = "rules.json"

DEFAULT_RULES = {
    "block_ips": [],
    "block_ports": [],
    "allow_protocols": [],
    "custom_rules": [],
}


class RulesManager:
    """Centralised rules I/O — replaces scattered load/save calls."""

    def __init__(self, path=RULES_FILE):
        self._path = path
        self._rules = None

    def load(self):
        """Load rules from disk (or return defaults)."""
        if os.path.exists(self._path):
            with open(self._path, "r") as f:
                data = json.load(f)
            for key, default_value in DEFAULT_RULES.items():
                data.setdefault(key, list(default_value))
            self._rules = data
        else:
            self._rules = {k: list(v) for k, v in DEFAULT_RULES.items()}
        return self._rules

    def save(self):
        """Persist current rules to disk."""
        with open(self._path, "w") as f:
            json.dump(self._rules, f, indent=4)

    @property
    def rules(self):
        if self._rules is None:
            self.load()
        return self._rules

    def reload(self):
        """Force a fresh read from disk."""
        return self.load()

    def add_custom_rule(self, rule):
        self.rules["custom_rules"].append(rule)
        self.save()

    def delete_custom_rule(self, index):
        deleted = self.rules["custom_rules"].pop(index)
        self.save()
        logging.info(f"Deleted rule: {deleted}")
        return deleted
