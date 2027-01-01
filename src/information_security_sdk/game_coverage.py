"""Game review topics, separate from OWASP compliance."""
import json
from importlib.resources import files


def game_catalog():
    return json.loads(files("information_security_sdk").joinpath(
        "data/game_security_catalog.json").read_text(encoding="utf-8"))


def game_coverage(findings):
    return [{**entry, "status": "CANDIDATE" if any(
                f["rule"] in entry["rules"] for f in findings) else "NOT_TESTED"}
            for entry in game_catalog()]
