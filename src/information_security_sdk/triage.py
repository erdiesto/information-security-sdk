"""Expiring, exact-file false-positive reviews from an approved policy."""

import hashlib
import json
from datetime import datetime, timezone, date
from pathlib import Path

from .analysis import MAX_FILE


def apply_reviews(root: Path, findings, policy, today=None):
    today = today or datetime.now(timezone.utc).date()
    reviews = policy.get("false_positives", [])
    if not isinstance(reviews, list):
        raise ValueError("false_positives must be a list")
    approved = {}
    for review in reviews:
        if not isinstance(review, dict) or not all(
            isinstance(review.get(k), str) and review[k].strip()
            for k in ("fingerprint", "reason", "expires")
        ):
            raise ValueError("Each false-positive review requires fingerprint, reason and expires")
        try:
            expires = date.fromisoformat(review["expires"])
        except ValueError as error:
            raise ValueError("Review expiry must be YYYY-MM-DD") from error
        if expires >= today:
            approved[review["fingerprint"]] = review
    root = root.resolve()
    digests = {}
    for finding in findings:
        if finding["status"] != "candidate":
            continue
        path = (root / finding["path"]).resolve()
        if not path.is_relative_to(root) or not path.is_file() or path.stat().st_size > MAX_FILE:
            continue
        if path not in digests:
            digests[path] = hashlib.sha256(path.read_bytes()).hexdigest()
        digest = digests[path]
        identity = [finding["rule"], finding["path"], finding["line"], finding["message"], digest]
        fingerprint = hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode()).hexdigest()
        finding["fingerprint"] = fingerprint
        if fingerprint in approved:
            review = approved[fingerprint]
            finding["status"] = "review_claim_unverified"
            finding["review"] = {"reason": review["reason"], "expires": review["expires"]}
