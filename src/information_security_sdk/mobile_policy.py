"""Server-side decisions over already verified evidence, not attestation verification."""

from dataclasses import dataclass


@dataclass(frozen=True)
class VerifiedIntegrity:
    """Construct only in a trusted server adapter after provider verification."""
    platform: str
    provider: str
    valid: bool
    request_hash: str
    verified_at: int


def evaluate_integrity(evidence: VerifiedIntegrity | None, *, expected_hash: str,
                       now: int, local_risk_hint: bool = False,
                       high_risk: bool = True, max_age: int = 300) -> dict:
    """Evaluate a request-bound attestation. Consume nonces atomically outside this function."""
    if max_age <= 0 or not expected_hash:
        raise ValueError("A request hash and positive max_age are required")
    providers = {"android": "play_integrity", "ios": "app_attest"}
    verified = (
        isinstance(evidence, VerifiedIntegrity)
        and evidence.platform in providers
        and providers[evidence.platform] == evidence.provider
        and evidence.valid is True
        and evidence.request_hash == expected_hash
        and type(evidence.verified_at) is int
        and 0 <= now - evidence.verified_at <= max_age
    )
    if not verified:
        return {"decision": "DENY" if high_risk else "STEP_UP", "reason": "integrity_unverified"}
    if local_risk_hint:
        return {"decision": "STEP_UP", "reason": "local_risk_hint"}
    return {"decision": "ALLOW", "reason": "integrity_evidence_accepted"}


@dataclass(frozen=True)
class GameEvent:
    event_id: str
    player_id: str
    match_id: str
    score_delta: int
    item_id: str | None = None


def evaluate_game_event(requested: GameEvent, authorized: GameEvent, *, already_processed: bool) -> dict:
    """Compare with a server-issued event. Persist and deduplicate atomically on the server."""
    if already_processed:
        return {"decision": "DENY", "reason": "duplicate_event"}
    if (not authorized.event_id or not authorized.player_id or not authorized.match_id
        or type(authorized.score_delta) is not int or authorized.score_delta < 0
        or type(requested.score_delta) is not int or requested != authorized):
        return {"decision": "DENY", "reason": "event_mismatch"}
    return {"decision": "ALLOW", "reason": "authorized_event"}
