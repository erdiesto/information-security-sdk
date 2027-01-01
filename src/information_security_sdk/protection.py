"""Shared read-only entry point for SDK, CLI and AI tool clients."""

import json
from pathlib import Path

from .agents import assess


def protect_me(source, policy, knowledge=None):
    """Assess an authorized source directory with an approved policy file."""
    config = json.loads(Path(policy).read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError("Policy must be a JSON object")
    return assess(Path(source), Path(knowledge) if knowledge else None, config)
