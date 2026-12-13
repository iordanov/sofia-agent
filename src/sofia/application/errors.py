"""Application errors: no raw adapter exception messages cross the boundary."""
from sofia.domain.errors import SofiaError, ConflictError

class NotFound(SofiaError):
    code = 'NOT_FOUND'

class AdapterError(SofiaError):
    code = 'ADAPTER_ERROR'

class PersistenceError(AdapterError):
    code = 'PERSISTENCE_ERROR'

class ModelError(AdapterError):
    code = 'MODEL_ERROR'

class ExecutionError(AdapterError):
    code = 'EXECUTION_ERROR'

class SandboxUnavailable(ExecutionError):
    code = 'SANDBOX_UNAVAILABLE'

class LeaseConflict(ConflictError):
    code = 'LEASE_CONFLICT'
