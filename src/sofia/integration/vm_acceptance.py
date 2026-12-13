"""External synthetic VM acceptance contract. Live launch is deliberately disabled.

The host controller owns the trusted runtime, boot artifacts and direct child.
Guest evidence never grants worker execution. No RPC, mounts, disk or network.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import base64
import fcntl
import hashlib
import math
import os
import re
import secrets
import selectors
import signal
import stat
import subprocess
import time

from sofia.adapters.outbound.development.manifest import canonical
from sofia.infrastructure.linux.sealed_tree import _NOEXEC, _SEALS, _write_all
from .protocol import decode, fields, integer, nonce, ProtocolError
from .vm_provisioning import VMTicket, fixtures, make_ticket, verify_receipt
from .vm_provisioning_journal import recover_evidence, _header, _entry, MAX_JOURNAL

LIVE_VM_ENABLED = False
CASES = ('normal', 'disconnect', 'crash-before-mount', 'crash-after-first-mount')
QEMU = '/usr/bin/qemu-system-x86_64'
MAX_BOOT = 256 * 1024 * 1024
MAX_SERIAL = 256 * 1024
MARKER = b'SOFIA_VM_RESULT_V1 '
HOST_SECONDS = (10, 600)
SENDER_UID = 65534
# No disks, network, monitor, passthrough, filesystem share, or arbitrary options.
QEMU_FIXED = ('-no-user-config', '-nodefaults', '-machine', 'q35,accel=tcg',
              '-cpu', 'qemu64', '-smp', '2', '-m', '1024', '-nic', 'none',
              '-display', 'none', '-monitor', 'none', '-serial', 'stdio',
              '-no-reboot', '-sandbox', 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny')


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _digest(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None:
        raise ProtocolError('Exact SHA256 required')
    return value


def _case(value):
    if type(value) is not str or value not in CASES:
        raise ProtocolError('Unknown synthetic scenario')
    return value


@dataclass(frozen=True, slots=True)
class VMContract:
    raw: bytes

    def __post_init__(self):
        d = fields(decode(self.raw), ('version','ticket','case','host_seconds','boot','qemu_sha256','argv_profile','live_enabled','execution_enabled'))
        if (canonical(d) != self.raw or type(d['version']) is not int or d['version'] != 1 or
                d['live_enabled'] is not False or d['execution_enabled'] is not False or
                d['argv_profile'] != _sha(canonical(list(QEMU_FIXED)))):
            raise ProtocolError('Offline VM contract required')
        ticket = VMTicket(canonical(d['ticket']))
        if ticket.data['sender_uid'] != SENDER_UID:
            raise ProtocolError('Fixed guest identity required')
        with fixtures() as (plan, _, _):
            if ticket.data['plan'] != plan.digest.value:
                raise ProtocolError('Exact synthetic plan required')
        _case(d['case']); integer(d['host_seconds'], *HOST_SECONDS)
        if d['host_seconds'] <= ticket.data['seconds']:
            raise ProtocolError('Host deadline must include guest startup')
        _digest(d['qemu_sha256'])
        boot = fields(d['boot'], ('kernel','base','overlay','initrd'))
        for row in boot.values():
            fields(row, ('sha256','bytes')); _digest(row['sha256']); integer(row['bytes'], 1, MAX_BOOT)
        if (boot['base']['bytes']%4 or boot['overlay']['bytes']%512 or
                boot['base']['bytes'] + boot['overlay']['bytes'] != boot['initrd']['bytes']):
            raise ProtocolError('Initrd size binding mismatch')

    @property
    def data(self):
        return decode(self.raw)

    @property
    def ticket(self):
        return VMTicket(canonical(self.data['ticket']))

    @property
    def digest(self):
        return _sha(self.raw)


def _asset(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BOOT:
        raise ProtocolError('Bounded boot bytes required')
    return {'sha256': _sha(raw), 'bytes': len(raw)}


def contract(kernel, base, overlay, qemu_sha256, *, case='normal', host_seconds=180, guest_seconds=30):
    """Preparation only; hashes identify bytes, not provenance or bootability."""
    _asset(kernel); _asset(base); _asset(overlay)
    from .vm_initramfs import verify_overlay
    verify_overlay(overlay)
    if len(base)%4 or len(base) + len(overlay) > MAX_BOOT:
        raise ProtocolError('Combined initramfs too large')
    with fixtures() as (plan, _, _):
        ticket = make_ticket(secrets.token_hex(16), secrets.token_hex(16), plan, SENDER_UID, guest_seconds)
    return VMContract(canonical({'version':1,'ticket':ticket.data,'case':case,'host_seconds':host_seconds,
        'boot':{'kernel':_asset(kernel),'base':_asset(base),'overlay':_asset(overlay),'initrd':_asset(base+overlay)},
        'qemu_sha256':qemu_sha256,'argv_profile':_sha(canonical(list(QEMU_FIXED))),
        'live_enabled':False,'execution_enabled':False}))


def _cmdline(c):
    t=c.ticket.data
    return ('console=ttyS0 rdinit=/init panic=-1 quiet '
            f"sofia.vm={t['vm']} sofia.challenge={t['challenge']} sofia.plan={t['plan']} "
            f"sofia.seconds={t['seconds']} sofia.case={c.data['case']} sofia.contract={c.digest}")


def guest_context(cmdline):
    """Only exact six Sofia boot tokens; normal kernel arguments are not authority."""
    if type(cmdline) is not str or len(cmdline)>4096 or not cmdline.isascii():
        raise ProtocolError('Invalid guest command line')
    values={}
    for token in cmdline.split():
        if not token.startswith('sofia.'):
            continue
        key, sep, val=token.partition('=')
        if not sep or key in values:
            raise ProtocolError('Duplicate/invalid guest token')
        values[key]=val
    fields(values, ('sofia.vm','sofia.challenge','sofia.plan','sofia.seconds','sofia.case','sofia.contract'))
    seconds=values['sofia.seconds']
    if re.fullmatch('[1-9][0-9]{0,2}',seconds) is None:
        raise ProtocolError('Invalid guest deadline')
    with fixtures() as (plan, _, _):
        if values['sofia.plan'] != plan.digest.value:
            raise ProtocolError('Synthetic plan mismatch')
        ticket=make_ticket(values['sofia.vm'],values['sofia.challenge'],plan,SENDER_UID,int(seconds))
    return ticket, _case(values['sofia.case']), _digest(values['sofia.contract'])


@contextmanager
def _pinned(raw, expected):
    if _asset(raw) != expected:
        raise ProtocolError('Boot artifact mismatch')
    with ExitStack() as stack:
        fd=os.memfd_create('sofia-vm-boot',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING|_NOEXEC)
        stack.callback(os.close,fd)
        _write_all(fd,raw); fcntl.fcntl(fd,fcntl.F_ADD_SEALS,_SEALS)
        ro=os.open(f'/proc/self/fd/{fd}',os.O_RDONLY|os.O_CLOEXEC)
        stack.callback(os.close,ro)
        _verify_boot_fd(ro, expected)
        yield ro


def _verify_boot_fd(fd, expected):
    st=os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_size!=expected['bytes'] or
            fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE!=os.O_RDONLY or
            fcntl.fcntl(fd,fcntl.F_GET_SEALS)&_SEALS!=_SEALS or os.get_inheritable(fd)):
        raise ProtocolError('Unsealed boot FD')
    h=hashlib.sha256(); offset=0
    while offset<st.st_size:
        part=os.pread(fd,min(65536,st.st_size-offset),offset)
        if not part:raise ProtocolError('Truncated boot artifact')
        h.update(part);offset+=len(part)
    if h.hexdigest()!=expected['sha256']:
        raise ProtocolError('Boot FD digest mismatch')


@dataclass(frozen=True, slots=True)
class Launch:
    contract: VMContract
    fds: tuple[int,int]

    def argv(self):
        if type(self.contract) is not VMContract or type(self.fds) is not tuple or len(self.fds)!=2 or len(set(self.fds))!=2:
            raise ProtocolError('Exact boot handles required')
        for name,fd in zip(('kernel','initrd'),self.fds):
            integer(fd,3,2**31-1);_verify_boot_fd(fd,self.contract.data['boot'][name])
        return (QEMU, *QEMU_FIXED, '-kernel',f'/proc/self/fd/{self.fds[0]}',
                '-initrd',f'/proc/self/fd/{self.fds[1]}','-append',_cmdline(self.contract))


@contextmanager
def prepare(c,kernel,base,overlay):
    if type(c) is not VMContract:
        raise ProtocolError('Exact VM contract required')
    for name,raw in (('base',base),('overlay',overlay)):
        if _asset(raw)!=c.data['boot'][name]:raise ProtocolError('Boot component mismatch')
    from .vm_initramfs import verify_overlay
    verify_overlay(overlay)
    with ExitStack() as stack:
        a=stack.enter_context(_pinned(kernel,c.data['boot']['kernel']))
        b=stack.enter_context(_pinned(base+overlay,c.data['boot']['initrd']))
        yield Launch(c,(a,b))


def launch_live(launch, qemu_fd, directory, *, approved_digest):
    """Prepared QEMU process adapter, hard-disabled in this release.

    A later reviewed release must additionally implement independent operator
    authorization, host runtime attestation and external cgroup/VM destruction
    before enabling this gate. No caller-supplied argv or executable path.
    """
    if not LIVE_VM_ENABLED:
        raise ProtocolError('Live hypervisor launch disabled in v0.11.8')
    if (type(launch) is not Launch or approved_digest!=launch.contract.digest or
            os.getuid()!=os.geteuid() or os.geteuid()==0):
        raise ProtocolError('Independent live release required')
    s=os.fstat(directory)
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700 or os.listdir(directory):
        raise ProtocolError('Fresh private QEMU working directory required')
    verify_qemu_fd(qemu_fd,launch.contract.data['qemu_sha256'])
    fds=(qemu_fd,directory,*launch.fds)
    if len(set(fds))!=4 or any(fd<3 for fd in fds):raise ProtocolError('Distinct pinned FDs required')
    argv=launch.argv()
    return subprocess.Popen(argv,executable=f'/proc/self/fd/{qemu_fd}',cwd=f'/proc/self/fd/{directory}',
        env={'PATH':'/usr/bin:/bin','LANG':'C','HOME':'/nonexistent','XDG_CONFIG_HOME':'/nonexistent'},
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
        pass_fds=fds,close_fds=True,start_new_session=True,umask=0o077)


def guest_result(ticket, contract_digest, case, root_exit, sender_exit, journal, fault):
    """Guest observation only; never trusted as host exit or destroy evidence."""
    _digest(contract_digest);_case(case)
    integer(root_exit,-255,255);integer(sender_exit,-255,255)
    if type(journal) is not bytes or len(journal)>MAX_JOURNAL or type(fault) is not str or fault not in ('none','before-mount','after-first-mount'):
        raise ProtocolError('Invalid guest observation')
    return canonical({'version':1,'ticket':ticket.digest,'contract':contract_digest,'case':case,
        'root_exit':root_exit,'sender_exit':sender_exit,'journal':base64.b64encode(journal).decode('ascii'),
        'fault':fault,'execution_enabled':False})


def extract_result(serial):
    if type(serial) is not bytes or len(serial)>MAX_SERIAL:
        raise ProtocolError('Bounded serial capture required')
    # Exactly one complete line, not arbitrary terminal output/ANSI decoding.
    lines=serial.split(b'\n')
    matches=[line[len(MARKER):].removesuffix(b'\r') for line in lines[:-1] if line.startswith(MARKER)]
    if len(matches)!=1 or lines[-1].startswith(MARKER):raise ProtocolError('Missing or ambiguous guest result')
    return matches[0]


def _guest_case(c, raw):
    d=fields(decode(raw),('version','ticket','contract','case','root_exit','sender_exit','journal','fault','execution_enabled'))
    if (canonical(d)!=raw or type(d['version']) is not int or d['version']!=1 or d['execution_enabled'] is not False or
            (d['ticket'],d['contract'],d['case'])!=(c.ticket.digest,c.digest,c.data['case'])):
        raise ProtocolError('Guest report binding mismatch')
    if type(d['journal']) is not str or len(d['journal'])>4*((MAX_JOURNAL+2)//3):
        raise ProtocolError('Guest journal size')
    try:journal=base64.b64decode(d['journal'],validate=True)
    except (ValueError,TypeError):raise ProtocolError('Invalid journal encoding') from None
    if guest_result(c.ticket,c.digest,d['case'],d['root_exit'],d['sender_exit'],journal,d['fault'])!=raw:
        raise ProtocolError('Noncanonical guest result')
    with fixtures() as (plan,_,_):
        if c.ticket.data['plan']!=plan.digest.value:raise ProtocolError('Wrong synthetic plan')
        if d['case']=='normal':
            receipt=recover_evidence(journal,c.ticket,plan)
            if d['root_exit']!=0 or d['sender_exit']!=0 or d['fault']!='none' or receipt is None:
                raise ProtocolError('Unconfirmed guest cleanup')
            verify_receipt(receipt,c.ticket,plan)
        else:
            # Negative tests require exact durable prefix and the expected failure,
            # not a fabricated CLEANED or merely any nonzero exit.
            entries=[_header(c.ticket),_entry('VERIFIED')]
            if d['case']=='disconnect':
                exits=(2,0,'none')
            else:
                entries.append(_entry('MOUNTING'))
                exits=(-9,2,'before-mount' if d['case']=='crash-before-mount' else 'after-first-mount')
            if (d['root_exit'],d['sender_exit'],d['fault'])!=exits or journal!=b''.join(canonical(e)+b'\n' for e in entries):
                raise ProtocolError('Unexpected negative case outcome')
    return d['case']


@dataclass(frozen=True, slots=True)
class HostObservation:
    serial: bytes
    elapsed_ms: int
    returncode: int | None
    reaped: bool
    timed_out: bool
    overflow: bool
    # No claim of whole VM destruction from guest output or merely process exit.

    def __post_init__(self):
        if type(self.serial) is not bytes or len(self.serial)>MAX_SERIAL:
            raise ProtocolError('Invalid capture')
        integer(self.elapsed_ms,0,2**63-1)
        if self.returncode is not None:integer(self.returncode,-255,255)
        if any(type(x) is not bool for x in (self.reaped,self.timed_out,self.overflow)) or self.reaped!=(self.returncode is not None):
            raise ProtocolError('Invalid host observation')


def disposition(c, observed, *, destruction_confirmed):
    """Host-only decision. Confirmation requires independent hypervisor evidence.

    This version cannot produce that evidence; simulated test inputs only.
    """
    if type(c) is not VMContract or type(observed) is not HostObservation or type(destruction_confirmed) is not bool:
        raise ProtocolError('Exact host observations required')
    accepted=False
    try:
        _guest_case(c,extract_result(observed.serial))
        accepted=(observed.reaped and observed.returncode==0 and not observed.timed_out and not observed.overflow and
                  observed.elapsed_ms<=c.data['host_seconds']*1000 and destruction_confirmed)
    except (ValueError,TypeError):pass
    return {'contract':c.digest,'case':c.data['case'],
        'status':'SYNTHETIC_EVIDENCE_ACCEPTABLE' if accepted else 'QUARANTINE_REQUIRED',
        'destruction_confirmed':destruction_confirmed,'execution_enabled':False,'live_enabled':False}


def supervise(child, *, started, end):
    """Watch an already spawned direct child outside the guest; no launch.

    Trusted single-owner caller; no concurrent reap. pidfd pins kill target.
    A separate service/cgroup watchdog is still required for controller crashes
    and descendants. Only inert subprocesses tested in this version.
    """
    if (type(child) is not subprocess.Popen or child.stdout is None or os.getuid()!=os.geteuid() or os.geteuid()==0 or
            type(started) is not float or type(end) is not float or not 0<end-started<=600 or started>time.monotonic()):
        raise ProtocolError('Invalid external child supervision')
    out=bytearray(); timed=False; overflow=False; pidfd=None
    try:
        if child.poll() is None:
            try:pidfd=os.pidfd_open(child.pid)
            except ProcessLookupError:
                if child.poll() is None:raise
        with selectors.DefaultSelector() as selector:
            fd=child.stdout.fileno();os.set_blocking(fd,False);selector.register(fd,selectors.EVENT_READ)
            while True:
                remaining=end-time.monotonic()
                if remaining<=0:timed=True;break
                if not selector.select(remaining):timed=True;break
                try:part=os.read(fd,min(65536,MAX_SERIAL+1-len(out)))
                except BlockingIOError:continue
                if not part:break
                out.extend(part)
                if len(out)>MAX_SERIAL:overflow=True;del out[MAX_SERIAL:];break
            if not timed and not overflow:
                try:child.wait(timeout=max(0,end-time.monotonic()))
                except subprocess.TimeoutExpired:timed=True
        if timed or overflow:
            if child.poll() is None and pidfd is not None:
                try:signal.pidfd_send_signal(pidfd,signal.SIGKILL)
                except ProcessLookupError:pass
            try:child.wait(timeout=3)
            except subprocess.TimeoutExpired:pass
        return HostObservation(bytes(out),max(0,math.ceil((time.monotonic()-started)*1000)),child.returncode,
                               child.returncode is not None,timed,overflow)
    finally:
        # On an unexpected read/selector error, try to contain the same child.
        try:
            if child.poll() is None and pidfd is not None:
                try:signal.pidfd_send_signal(pidfd,signal.SIGKILL)
                except ProcessLookupError:pass
                try:child.wait(timeout=3)
                except subprocess.TimeoutExpired:pass
        finally:
            if pidfd is not None:os.close(pidfd)
            child.stdout.close()


def verify_qemu_fd(fd, expected):
    """Read-only hash of an administrator-provided regular executable FD.

    This is not a full QEMU dynamic-loader/library/firmware attestation.
    No executable is invoked, nor is the path opened here.
    """
    _digest(expected);integer(fd,0,2**31-1)
    st=os.fstat(fd)
    def stamp(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o7022 or not st.st_mode&0o111 or
            not 0<st.st_size<=MAX_BOOT or fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE!=os.O_RDONLY or os.get_inheritable(fd)):
        raise ProtocolError('Untrusted host executable FD')
    h=hashlib.sha256();offset=0
    while offset<st.st_size:
        part=os.pread(fd,min(65536,st.st_size-offset),offset)
        if not part:raise ProtocolError('Truncated host executable')
        h.update(part);offset+=len(part)
    if h.hexdigest()!=expected or stamp(os.fstat(fd))!=stamp(st):raise ProtocolError('Host executable mismatch')
    return expected
