"""Persistent at-most-once admission of RPC mutations per authenticated Linux UID.

This is not exactly-once execution. A committed claim is retained on every
subsequent failure; the operator must inspect state before issuing a new request.
Claims from v0.10 cannot be reconstructed. No automatic pruning or reuse.
"""
from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.domain.errors import SofiaError, LimitError
from .protocol import integer, nonce

MAX_CLAIMS_PER_UID = 4096


class RequestReplay(SofiaError):
    code = 'REQUEST_REPLAY'


class RequestLimit(LimitError):
    code = 'REQUEST_LIMIT'


class RpcReplayGuard:
    def __init__(self, uow):
        if type(uow) is not SQLiteUnitOfWork:
            raise ValueError('SQLite request claims required')
        self._uow = uow

    def claim(self, uid, request_nonce):
        integer(uid, 1, 2**31 - 1)
        nonce(request_nonce)
        with self._uow.transaction():
            if self._uow._run('SELECT 1 FROM rpc_claims WHERE uid=? AND nonce=?',
                              (uid, request_nonce)).fetchone():
                raise RequestReplay('Request already admitted; inspect state')
            count = self._uow._run('SELECT count(*) FROM rpc_claims WHERE uid=?', (uid,)).fetchone()[0]
            if count >= MAX_CLAIMS_PER_UID:
                raise RequestLimit('Request claim capacity exhausted')
            self._uow._run('INSERT INTO rpc_claims VALUES(?,?)', (uid, request_nonce))
