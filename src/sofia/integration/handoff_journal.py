"""Exclusive durable local journal; interrupted sessions require quarantine.

Never reopens a device, unmounts, reuses a session or removes evidence. Root and
same-UID processes and a local durable filesystem are trusted.
"""
from contextlib import contextmanager
import os
import re
import stat
from sofia.adapters.outbound.development.manifest import canonical
from .config import absolute, trusted_ancestors
from .protocol import decode, fields, nonce, ProtocolError

NAME = 'handoff.jsonl'
MAX_LOG = 4096
TERMINAL = ('RELEASED','DISCONNECTED','TIMEOUT','REJECTED')


class HandoffJournal:
    def __init__(self, directory):
        self.directory = absolute(str(directory))

    @contextmanager
    def _directory(self):
        if os.getuid() != os.geteuid() or os.geteuid() == 0:
            raise ProtocolError('Non-root journal owner required')
        trusted_ancestors(self.directory / NAME)
        fd = os.open(self.directory, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
                raise ProtocolError('Private journal directory required')
            yield fd
        finally:
            os.close(fd)

    @contextmanager
    def session(self, plan, challenge, worker_uid):
        header = {'version':1,'plan':plan,'challenge':challenge,'worker_uid':worker_uid,
                  'receiver_uid':os.geteuid(),'receiver_pid':os.getpid(),'state':'PENDING','execution_enabled':False}
        _header(header)
        with self._directory() as directory:
            fd = os.open(NAME, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600, dir_fd=directory)
            try:
                def append(obj):
                    raw = canonical(obj)+b'\n'
                    if os.write(fd, raw) != len(raw):
                        raise OSError('Incomplete journal write')
                    os.fsync(fd)
                append(header)
                os.fsync(directory)
                state = 'PENDING'
                def record(next_state):
                    nonlocal state
                    if state not in ('PENDING','VERIFIED') or next_state not in TERMINAL+('VERIFIED',) or (next_state=='VERIFIED' and state!='PENDING') or (next_state=='RELEASED' and state!='VERIFIED'):
                        raise ProtocolError('Invalid journal transition')
                    append({'state':next_state})
                    state = next_state
                yield record
                if state not in TERMINAL:
                    raise ProtocolError('Incomplete handoff; quarantine required')
            finally:
                os.close(fd)

    def recover(self, *, expected=None):
        """Inspect only; absence/incomplete/malformed evidence never claims cleanup."""
        with self._directory() as directory:
            try:
                fd = os.open(NAME, os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                return {'status':'NO_EVIDENCE','cleanup_confirmed':False,'execution_enabled':False}
            try:
                st = os.fstat(fd)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or
                        stat.S_IMODE(st.st_mode)!=0o600 or not 0<st.st_size<=MAX_LOG):
                    raise ProtocolError('Unsafe journal')
                raw = os.read(fd, MAX_LOG+1)
                if len(raw)!=st.st_size or not raw.endswith(b'\n'):
                    raise ProtocolError('Incomplete journal')
                lines = raw.splitlines()
                values = [decode(line) for line in lines]
                if any(canonical(v)!=line for v,line in zip(values,lines)) or len(values)>3:
                    raise ProtocolError('Invalid journal encoding')
                _header(values[0])
                if expected is not None and expected != (values[0]['plan'], values[0]['challenge'], values[0]['receiver_pid']):
                    raise ProtocolError('Journal session mismatch')
                states = [fields(v,('state',))['state'] for v in values[1:]]
                valid = (states in ([],['VERIFIED']) or
                    (len(states)==1 and states[0] in TERMINAL and states[0]!='RELEASED') or
                    (len(states)==2 and states[0]=='VERIFIED' and states[1] in TERMINAL))
                if not valid:
                    raise ProtocolError('Invalid journal sequence')
                done = bool(states and states[-1] in TERMINAL)
                return {'status':states[-1] if done else 'QUARANTINE_REQUIRED',
                        'cleanup_confirmed':done,'execution_enabled':False}
            except (ValueError,OSError,IndexError,TypeError):
                return {'status':'QUARANTINE_REQUIRED','cleanup_confirmed':False,'execution_enabled':False}
            finally:
                os.close(fd)


def _header(obj):
    fields(obj,('version','plan','challenge','worker_uid','receiver_uid','receiver_pid','state','execution_enabled'))
    if (type(obj['version']) is not int or obj['version']!=1 or type(obj['plan']) is not str or
            not re.fullmatch('[0-9a-f]{64}',obj['plan']) or obj['state']!='PENDING' or
            obj['execution_enabled'] is not False or type(obj['receiver_uid']) is not int or
            obj['receiver_uid']!=os.geteuid() or type(obj['receiver_pid']) is not int or
            obj['receiver_pid']<=0 or type(obj['worker_uid']) is not int or
            not 0<obj['worker_uid']<2**32-1 or obj['worker_uid']==obj['receiver_uid']):
        raise ProtocolError('Invalid journal header')
    nonce(obj['challenge'])
