"""Transaction checks over trusted server approvals. Not a payment processor."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Transaction:
    transaction_id: str
    principal_id: str
    source_account: str
    destination_account: str
    amount_minor: int
    currency: str


@dataclass(frozen=True)
class TransactionApproval:
    transaction: Transaction
    expires_at: int


def evaluate_transaction(request: Transaction, approval: TransactionApproval | None, *,
                         now: int, already_processed: bool, limit_minor: int) -> dict:
    """Require a trusted, transaction-bound approval and a server-configured limit."""
    if already_processed:
        return {"decision": "DENY", "reason": "duplicate_transaction"}
    if (not isinstance(approval, TransactionApproval) or not isinstance(request, Transaction)
        or type(approval.expires_at) is not int or approval.expires_at < now
        or request != approval.transaction):
        return {"decision": "DENY", "reason": "approval_invalid_or_mismatched"}
    if (not all(isinstance(v, str) and v for v in (
            request.transaction_id, request.principal_id, request.source_account,
            request.destination_account, request.currency))
        or type(request.amount_minor) is not int or type(limit_minor) is not int
        or not 0 < request.amount_minor <= limit_minor):
        return {"decision": "DENY", "reason": "invalid_amount_or_identity"}
    return {"decision": "ALLOW", "reason": "transaction_approval_accepted"}
