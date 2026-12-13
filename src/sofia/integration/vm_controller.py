"""One-shot external controller reference; never starts a hypervisor in this release.

The adapter in run_simulated is a trusted test double, not a configurable RPC.
A persistent claim is created before the callback. Uncertain sessions cannot
be resumed. Guest claims cannot establish external destruction.
"""
from contextlib import contextmanager
import hashlib
import os
import stat
import time
from .protocol import decode, fields, ProtocolError
from .vm_acceptance import VMContract, HostObservation, disposition, prepare, MAX_SERIAL
from sofia.adapters.outbound.development.manifest import canonical

MAX_RECORD=8192


def _directory(fd):
    s=os.fstat(fd)
    if (os.getuid()!=os.geteuid() or os.geteuid()==0 or not stat.S_ISDIR(s.st_mode) or
            s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700):
        raise ProtocolError('Private nonroot controller directory required')


def _name(c):
    if type(c) is not VMContract:raise ProtocolError('Exact VM contract required')
    return 'vm-'+c.ticket.data['vm']+'.jsonl'


def _capture_name(c):
    return _name(c).removesuffix('.jsonl')+'.serial'


def _store_capture(directory,c,raw):
    fd=os.open(_capture_name(c),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=directory)
    try:
        os.fchmod(fd,0o600)
        if os.write(fd,raw)!=len(raw):raise OSError('Incomplete serial capture')
        os.fsync(fd);os.fsync(directory)
    finally:os.close(fd)


def _read_capture(directory,c):
    fd=os.open(_capture_name(c),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
    try:
        s=os.fstat(fd)
        if (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid() or
                stat.S_IMODE(s.st_mode)!=0o600 or not 0<=s.st_size<=MAX_SERIAL):
            raise ProtocolError('Unsafe serial capture')
        raw=os.pread(fd,MAX_SERIAL+1,0);a=os.fstat(fd)
        if len(raw)!=s.st_size or (s.st_size,s.st_ctime_ns,s.st_mtime_ns)!=(a.st_size,a.st_ctime_ns,a.st_mtime_ns):
            raise ProtocolError('Serial capture changed')
        return raw
    finally:os.close(fd)


def _pending(c):
    return {'version':1,'contract':c.digest,'vm':c.ticket.data['vm'],'state':'PENDING',
            'simulated':True,'execution_enabled':False}


def _terminal(c,result):
    return {'version':1,'contract':c.digest,'state':'TERMINAL','result':result,
            'simulated':True,'execution_enabled':False}


def _append(fd,data):
    raw=canonical(data)+b'\n'
    if os.write(fd,raw)!=len(raw):raise OSError('Incomplete controller journal')
    os.fsync(fd)


@contextmanager
def _claim(directory,c):
    _directory(directory)
    fd=os.open(_name(c),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=directory)
    try:
        os.fchmod(fd,0o600);_append(fd,_pending(c));os.fsync(directory)
        yield fd
    finally:os.close(fd)


def _report(c,o,confirmed):
    result=disposition(c,o,destruction_confirmed=confirmed)
    return {'status':'SIMULATED_ACCEPTABLE' if result['status']=='SYNTHETIC_EVIDENCE_ACCEPTABLE' else 'QUARANTINE_REQUIRED',
            'case':c.data['case'],'serial_sha256':hashlib.sha256(o.serial).hexdigest(),
            'elapsed_ms':o.elapsed_ms,'returncode':o.returncode,'reaped':o.reaped,
            'timed_out':o.timed_out,'overflow':o.overflow,'simulated_destruction':confirmed,
            'execution_enabled':False,'live_enabled':False}


def run_simulated(directory,c,kernel,base,overlay,adapter):
    """Test-only orchestration with a trusted local adapter and no real launcher.

    adapter(Launch, started, end) returns (HostObservation, bool) from a test.
    It must not start a VM. A durable claim precedes the adapter invocation.
    """
    with _claim(directory,c) as journal:
        started=time.monotonic();end=started+c.data['host_seconds']
        with prepare(c,kernel,base,overlay) as launch:
            launch.argv()
            observed,confirmed=adapter(launch,started,end)
            if type(observed) is not HostObservation or type(confirmed) is not bool:
                raise ProtocolError('Invalid test adapter observation')
            result=_report(c,observed,confirmed)
            # External elapsed deadline includes preparation and adapter delay.
            if time.monotonic()>end:result['status']='QUARANTINE_REQUIRED'
            _store_capture(directory,c,observed.serial)
            _append(journal,_terminal(c,result))
            return result


def recover(directory,c):
    """Read historical simulated record; never recover a live authorization."""
    _directory(directory)
    failure={'status':'QUARANTINE_REQUIRED','execution_enabled':False,'live_enabled':False}
    try:
        fd=os.open(_name(c),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
        try:
            s=os.fstat(fd)
            if (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid() or
                    stat.S_IMODE(s.st_mode)!=0o600 or not 0<s.st_size<=MAX_RECORD):return failure
            raw=os.pread(fd,MAX_RECORD+1,0);a=os.fstat(fd)
            if len(raw)!=s.st_size or (s.st_size,s.st_ctime_ns,s.st_mtime_ns)!=(a.st_size,a.st_ctime_ns,a.st_mtime_ns):return failure
        finally:os.close(fd)
        if not raw.endswith(b'\n'):return failure
        lines=raw[:-1].split(b'\n')
        if len(lines)!=2 or lines[0]!=canonical(_pending(c)):return failure
        terminal=decode(lines[1]);r=terminal['result']
        if lines[1]!=canonical(_terminal(c,r)):return failure
        fields(r,('status','case','serial_sha256','elapsed_ms','returncode','reaped','timed_out','overflow','simulated_destruction','execution_enabled','live_enabled'))
        from .vm_acceptance import _digest
        _digest(r['serial_sha256'])
        from .protocol import integer
        integer(r['elapsed_ms'],0,2**63-1)
        if r['returncode'] is not None:integer(r['returncode'],-255,255)
        if (r['case']!=c.data['case'] or r['status'] not in ('SIMULATED_ACCEPTABLE','QUARANTINE_REQUIRED') or
                r['execution_enabled'] is not False or r['live_enabled'] is not False or
                any(type(r[k]) is not bool for k in ('reaped','timed_out','overflow','simulated_destruction')) or
                r['reaped']!=(r['returncode'] is not None)):
            return failure
        capture=_read_capture(directory,c)
        o=HostObservation(capture,r['elapsed_ms'],r['returncode'],r['reaped'],r['timed_out'],r['overflow'])
        expected=_report(c,o,r['simulated_destruction'])
        if expected['serial_sha256']!=r['serial_sha256']:return failure
        if r['status']=='SIMULATED_ACCEPTABLE' and expected!=r:return failure
        return r
    except (OSError,ValueError,TypeError,KeyError):return failure
