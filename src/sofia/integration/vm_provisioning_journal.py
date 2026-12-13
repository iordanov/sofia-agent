"""One-shot root guest journal and exclusive cooperative provisioner lock.

The fixed private root directory is provisioned out-of-band in a disposable
VM. No auto-repair, no deletion, no reclaim of old locks or foreign loops.
"""
from contextlib import contextmanager
import fcntl
import os
import stat
from sofia.adapters.outbound.development.manifest import canonical
from .protocol import decode, ProtocolError
from .vm_provisioning import VMTicket, verify_receipt

STATE_DIR='/run/sofia-provisioner'
TICKET='ticket.json'
JOURNAL='provision.jsonl'
MAX_JOURNAL=16384
STATES=('PENDING','VERIFIED','MOUNTING','CLEANED')


def _root():
    if os.getuid()!=0 or os.geteuid()!=0:
        raise ProtocolError('Root guest administrator required')


def _header(ticket):
    return {'version':1,'ticket':ticket.digest,'state':'PENDING','execution_enabled':False}


def _entry(state,raw=None):
    if state=='CLEANED':
        return {'state':state,'receipt':decode(raw)}
    if raw is not None:raise ProtocolError('Unexpected receipt')
    return {'state':state}


def recover_evidence(raw,ticket,plan):
    """Return exact receipt only for a complete canonical journal; never resume."""
    try:
        if type(raw) is not bytes or not 0<len(raw)<=MAX_JOURNAL or not raw.endswith(b'\n'):
            return None
        lines=raw[:-1].split(b'\n')
        if len(lines)!=4:return None
        values=[decode(line) for line in lines]
        if any(canonical(v)!=line for v,line in zip(values,lines)):return None
        if lines[:3]!=[canonical(_header(ticket)),canonical(_entry('VERIFIED')),canonical(_entry('MOUNTING'))]:return None
        r=canonical(values[3]['receipt'])
        if values[3]!=_entry('CLEANED',r):return None
        verify_receipt(r,ticket,plan)
        return r
    except (ValueError,TypeError,KeyError,AttributeError):
        return None


@contextmanager
def guest_lock():
    """Pin fixed /run child; lock covers all cooperative allocations and cleanup."""
    _root()
    parent=os.open('/run',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(parent)
        if s.st_uid!=0 or s.st_mode&0o022:raise ProtocolError('Unsafe /run')
        directory=os.open('sofia-provisioner',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        try:
            s=os.fstat(directory)
            if s.st_uid!=0 or s.st_gid!=0 or stat.S_IMODE(s.st_mode)!=0o700:
                raise ProtocolError('Private root guest state required')
            fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
            yield directory
        finally:os.close(directory)
    finally:os.close(parent)


def load_ticket(directory):
    _root()
    fd=os.open(TICKET,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=directory)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=0 or before.st_gid!=0 or before.st_nlink!=1 or
                stat.S_IMODE(before.st_mode)!=0o400 or not 0<before.st_size<=4096):
            raise ProtocolError('Unsafe VM ticket')
        raw=os.pread(fd,4097,0);after=os.fstat(fd)
        if len(raw)!=before.st_size or (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ProtocolError('Ticket changed')
        return VMTicket(raw)
    finally:os.close(fd)


@contextmanager
def guest_journal(directory,ticket,plan):
    _root()
    fd=os.open(JOURNAL,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=directory)
    try:
        os.fchmod(fd,0o600)
        index=0
        def record(state,raw=None):
            nonlocal index
            if index>=len(STATES) or state!=STATES[index] or (state!='CLEANED' and raw is not None):
                raise ProtocolError('Invalid guest journal transition')
            if state=='CLEANED':verify_receipt(raw,ticket,plan)
            data=canonical(_header(ticket) if index==0 else _entry(state,raw))+b'\n'
            if os.write(fd,data)!=len(data):raise OSError('Incomplete guest journal write')
            os.fsync(fd)
            if index==0:os.fsync(directory)
            index+=1
        yield record
        if index!=len(STATES):raise ProtocolError('Guest cleanup not confirmed; discard VM')
    finally:os.close(fd)
