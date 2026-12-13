#!/usr/bin/env python3
"""Future synthetic guest launcher; hard-disabled in v0.11.8.

Only for a separately reviewed initramfs, with /init as trusted parent.
Do not execute on a host. Boot marker/UID checks are not VM attestation.
"""
from contextlib import ExitStack
import os
import select
import signal
import socket
import stat
import subprocess
import sys
import time

# When installed at the fixed guest path, -I ignores PYTHONPATH.
if __file__ == '/opt/sofia/deployment/gentoo/vm_guest_acceptance.py':
    sys.path.insert(0,'/opt/sofia/src')
    sys.path.insert(0,'/opt/sofia/deployment/gentoo')
from sofia.integration import vm_acceptance as acceptance
from sofia.integration.vm_provisioning import fixtures, receive_images, send_synthetic, authenticate_vm
from sofia.integration.vm_provisioning_journal import guest_lock, guest_journal, load_ticket, STATE_DIR, JOURNAL
from sofia.integration.fd_handoff import deadline, packet, _expect
from sofia.integration.protocol import ProtocolError
from sofia.infrastructure.linux import fd_transport as transport
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.integration.mount_provisioner import VM_ROOT, ROLES

LIVE_GUEST_ENABLED=False
SCRIPT='/opt/sofia/deployment/gentoo/vm_guest_acceptance.py'
PYTHON='/usr/bin/python3'
CHANNEL_DIR='/run/sofia-vm-channel'
CHANNEL=CHANNEL_DIR+'/control.sock'
FAULT=STATE_DIR+'/fault'
UID=acceptance.SENDER_UID


def _gate(role):
    if (not LIVE_GUEST_ENABLED or os.environ.get('SOFIA_GUEST_ACCEPTANCE')!='1' or
            __file__!=SCRIPT or os.getuid()!=os.geteuid() or
            os.getuid()!=(UID if role=='sender' else 0) or
            (role=='launcher' and os.getppid()!=1)):
        raise ProtocolError('Guest acceptance disabled')
    with open('/proc/cmdline','r',encoding='ascii') as f:raw=f.read(4097)
    return acceptance.guest_context(raw)


def _write_new(path,raw,mode):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    try:
        os.fchmod(fd,mode)
        if os.write(fd,raw)!=len(raw):raise OSError('Incomplete guest state')
        os.fsync(fd)
    finally:os.close(fd)
    directory=os.open(os.path.dirname(path),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:os.fsync(directory)
    finally:os.close(directory)


def _read_optional(path,maximum):
    try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    except FileNotFoundError:return b''
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_gid!=0 or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)!=0o600 or s.st_size>maximum:
            raise ProtocolError('Unsafe guest evidence')
        raw=os.pread(fd,maximum+1,0);a=os.fstat(fd)
        if len(raw)!=s.st_size or (s.st_size,s.st_ctime_ns,s.st_mtime_ns)!=(a.st_size,a.st_ctime_ns,a.st_mtime_ns):
            raise ProtocolError('Guest evidence changed')
        return raw
    finally:os.close(fd)


def _make_state(ticket):
    # Fresh guest only. Existing state is never repaired or removed.
    os.umask(0o077)
    os.mkdir(STATE_DIR,0o700);_write_new(STATE_DIR+'/ticket.json',ticket.raw,0o400)
    os.mkdir(VM_ROOT,0o700)
    for role in ROLES:os.mkdir(VM_ROOT+'/'+role,0o700)
    os.mkdir(CHANNEL_DIR,0o700);os.chown(CHANNEL_DIR,0,UID);os.chmod(CHANNEL_DIR,0o710)


def _fault(kind):
    _write_new(FAULT,kind.encode('ascii'),0o600)
    os.kill(os.getpid(),signal.SIGKILL)
    raise ProtocolError('Fault signal unexpectedly returned')


def _provisioner(case):
    """Fixed local fault hooks, only in the separately gated root guest child."""
    import vm_provisioner_probe as root_probe
    import vm_mount_probe as vm
    if case=='crash-before-mount':
        def crash(*args):_fault('before-mount')
        return crash
    if case=='crash-after-first-mount':
        original=vm.Kernel
        class CrashKernel(original):
            def mount_romfs(self,fd,target):
                super().mount_romfs(fd,target)
                _fault('after-first-mount')
        def crash(*args):
            vm.Kernel=CrashKernel
            try:return root_probe.provision(*args)
            finally:vm.Kernel=original
        return crash
    return root_probe.provision


def root_child(ticket,case,ready_fd):
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as listener:
        transport.prepare_socket(listener);listener.settimeout(ticket.data['seconds'])
        listener.bind(CHANNEL);os.chown(CHANNEL,0,UID);os.chmod(CHANNEL,0o660);listener.listen(1)
        try:
            if os.write(ready_fd,b'R')!=1:raise OSError('Guest readiness failed')
        finally:os.close(ready_fd)
        conn,_=listener.accept()
        with conn,guest_lock() as directory:
            transport.prepare_socket(conn)
            if load_ticket(directory).raw!=ticket.raw:raise ProtocolError('Ticket changed')
            with fixtures() as (plan,trees,_),guest_journal(directory,ticket,plan) as journal:
                receive_images(conn,ticket,plan,trees,journal,_provisioner(case))
    return 0


def _disconnect(sock,ticket):
    # Exact authenticated transfer, then disconnect before release (no mount).
    with fixtures() as (plan,trees,images),ExitStack() as stack:
        cred=authenticate_vm(sock,ticket,receiver=False);end=deadline(ticket.data['seconds'])
        token=ticket.data['challenge']
        raw,_=transport.receive_packet(sock,cred,0,end);_expect(raw,'challenge',plan,token)
        fds=[]
        for spec,tree,image in zip(plan.specifications,trees,images):
            fd=image.duplicate_verified(tree,spec[1]);stack.callback(os.close,fd);fds.append(fd)
        transport.send_packet(sock,packet('offer',plan,token),tuple(fds),end)
        raw,_=transport.receive_packet(sock,cred,0,end);_expect(raw,'accepted',plan,token)
    return 0


def sender_child(ticket,case):
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as conn:
        transport.prepare_socket(conn);conn.settimeout(ticket.data['seconds']);conn.connect(CHANNEL)
        if case=='disconnect':return _disconnect(conn,ticket)
        send_synthetic(conn,ticket)
    return 0


def _remaining(end):
    remain=end-time.monotonic()
    if remain<=0:raise TimeoutError('Guest orchestration deadline')
    return remain


def launcher(ticket,case,contract_digest):
    """One fixed session, launched by separately reviewed guest /init.

    Guest /init must arrange proc/devtmpfs/sysfs and shutdown. Host watchdog
    independently bounds the whole emulator lifetime. No host files are shared.
    """
    end=time.monotonic()+ticket.data['seconds']+5
    _make_state(ticket)
    env={'PATH':'/usr/bin:/bin','LANG':'C','SOFIA_GUEST_ACCEPTANCE':'1',
         'SOFIA_MOUNT_VM':'1','SOFIA_FD_MOUNT_VM':'1'}
    children=[];r,w=os.pipe2(os.O_CLOEXEC)
    try:
        try:
            root=subprocess.Popen([PYTHON,'-I','-B',SCRIPT,'root',str(w)],env=env,stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,pass_fds=(w,))
            children.append(root)
        finally:os.close(w)
        if not select.select([r],[],[],_remaining(end))[0] or os.read(r,1)!=b'R':
            raise ProtocolError('Guest root readiness unconfirmed')
        sender=subprocess.Popen([PYTHON,'-I','-B',SCRIPT,'sender'],env=env,stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,user=UID,group=UID,extra_groups=())
        children.append(sender)
        root_exit=root.wait(timeout=_remaining(end));sender_exit=sender.wait(timeout=_remaining(end))
        journal=_read_optional(STATE_DIR+'/'+JOURNAL,16384)
        fault=_read_optional(FAULT,64).decode('ascii') or 'none'
        raw=acceptance.guest_result(ticket,contract_digest,case,root_exit,sender_exit,journal,fault)
        # Only the trusted guest launcher emits the structured result line.
        sys.stdout.buffer.write(acceptance.MARKER+raw+b'\n');sys.stdout.buffer.flush()
        return 0
    finally:
        os.close(r)
        for child in children:
            if child.poll() is None:child.kill()
        for child in children:
            try:child.wait(timeout=2)
            except subprocess.TimeoutExpired:pass  # whole guest must be discarded


def main(argv=None):
    args=sys.argv[1:] if argv is None else argv
    try:
        if args not in (['launcher'],['sender']) and not (len(args)==2 and args[0]=='root' and args[1].isascii() and args[1].isdigit() and len(args[1])<=7 and 3<=int(args[1])<=1048575):
            raise ProtocolError('Fixed guest role required')
        ticket,case,digest=_gate(args[0])
        if args[0]=='launcher':return launcher(ticket,case,digest)
        if args[0]=='sender':return sender_child(ticket,case)
        return root_child(ticket,case,int(args[1]))
    except (OSError,ValueError,TypeError,EOFError,IsolationError,subprocess.TimeoutExpired):
        print('Synthetic guest acceptance refused or incomplete.',file=sys.stderr)
        return 2


if __name__=='__main__':raise SystemExit(main())
