"""Stable domain errors. Messages must not contain secrets."""
class SofiaError(Exception):
    code = "SOFIA_ERROR"


class DomainError(SofiaError):
    code = "DOMAIN_ERROR"


class InvariantViolation(DomainError):
    code = "INVARIANT_VIOLATION"


class InvalidTransition(DomainError):
    code = "INVALID_TRANSITION"


class InvalidPlan(DomainError):
    code = "INVALID_PLAN"


class AuthorizationError(SofiaError):
    code = "AUTHORIZATION_ERROR"


class AccessDenied(AuthorizationError):
    code = "ACCESS_DENIED"


class ApprovalRequired(AuthorizationError):
    code = "APPROVAL_REQUIRED"


class ApprovalInvalid(AuthorizationError):
    code = "APPROVAL_INVALID"


class ConflictError(SofiaError):
    code = "CONFLICT"


class RevisionConflict(ConflictError):
    code = "REVISION_CONFLICT"


class LimitError(SofiaError):
    code = "LIMIT_ERROR"


class BudgetExceeded(LimitError):
    code = "BUDGET_EXCEEDED"
