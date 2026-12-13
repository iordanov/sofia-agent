#!/usr/bin/env python3
"""OPT-IN disposable VM reference only; never run on the Gentoo host.

This isolated script accepts no project, image, path, command or device input.
The three images contain fixed inert fixture bytes. The privileged Linux path
is NOT connected to the agent, and remains untested until explicit VM approval.
Even the opt-in cannot prove that the machine is a disposable VM.
"""
from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
import fcntl
import json
import os
import platform
import stat
import struct
import sys

from sofia.infrastructure.linux import mount_inspection as inspect
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.infrastructure.linux.romfs_image import build_romfs
from sofia.infrastructure.linux.sealed_tree import seal_snapshot_files
from sofia.integration.mount_provisioner import VM_ROOT, ROLES

# Privileged operations exist ONLY in this standalone future VM harness.
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REC, MS_PRIVATE = 16384, 1 << 18
LOOP_CTL_GET_FREE, LOOP_CONFIGURE = 0x4C82, 0x4C0A
OPT_IN = '--disposable-vm-synthetic-only'


class Kernel:
    def __init__(self):
        libc = ctypes.CDLL(None, use_errno=True)
        self._unshare = libc.unshare
        self._unshare.argtypes = [ctypes.c_int]
        self._unshare.restype = ctypes.c_int
        self._mount = libc.mount
        self._mount.argtypes = [ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_ulong,ctypes.c_void_p]
        self._mount.restype = ctypes.c_int
        self._umount = libc.umount2
        self._umount.argtypes = [ctypes.c_char_p,ctypes.c_int]
        self._umount.restype = ctypes.c_int

    @staticmethod
    def _checked(result):
        if result != 0:
            raise OSError(ctypes.get_errno(), 'VM kernel operation failed')

    def new_namespace(self):
        self._checked(self._unshare(inspect.CLONE_NEWNS))

    def private(self):
        self._checked(self._mount(None,b'/',None,MS_REC|MS_PRIVATE,None))

    def mount_romfs(self, fd, target):
        # Mount source resolves the pinned block FD, never an untrusted path.
        self._checked(self._mount(f'/proc/thread-self/fd/{fd}'.encode(),os.fsencode(target),b'romfs',
                                  MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC,None))

    def unmount(self, target):
        # No lazy detach or force. A failure must quarantine the entire VM.
        self._checked(self._umount(os.fsencode(target),0))


def _gate(argv):
    if (argv != [OPT_IN] or os.environ.get('SOFIA_MOUNT_VM') != '1' or
            os.getuid() != 0 or os.geteuid() != 0 or platform.system() != 'Linux' or
            platform.machine() not in ('x86_64','aarch64') or struct.calcsize('P') != 8 or
            len(os.listdir('/proc/self/task')) != 1):
        raise IsolationError('VM mount probe disabled')


def _directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        if s.st_uid!=0 or s.st_gid!=0 or stat.S_IMODE(s.st_mode)!=0o700:
            raise IsolationError('VM staging directory must be root:root 0700')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _check_staging():
    # The disposable VM administrator must pre-create these empty directories.
    parent=os.stat('/run',follow_symlinks=False)
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=0 or parent.st_mode&0o022:
        raise IsolationError('Unsafe VM staging parent')
    with ExitStack() as stack:
        top=_directory(VM_ROOT);stack.callback(os.close,top)
        if set(os.listdir(top))!=set(ROLES):
            raise IsolationError('Unexpected VM staging inventory')
        base_id=inspect.mount_id(top)
        for role in ROLES:
            fd=_directory(VM_ROOT+'/'+role);stack.callback(os.close,fd)
            if os.listdir(fd) or inspect.mount_id(fd)!=base_id:
                raise IsolationError('Staging must contain empty unmounted roles')
        if any(r.target==VM_ROOT or r.target.startswith(VM_ROOT+'/') for r in inspect._mountinfo().values()):
            raise IsolationError('Existing VM mount denied')


def _config_payload(image_fd):
    # loop_config: u32 fd, u32 block size, loop_info64, eight reserved u64.
    info=struct.pack('=QQQQQIIII64s64s32sQQ',0,0,0,0,0,0,0,0,inspect.LOOP_FLAGS,b'',b'',b'',0,0)
    return struct.pack('=II',image_fd,512)+info+bytes(64)


@dataclass(frozen=True,slots=True)
class LoopHandle:
    fd: int
    path: str
    device: tuple[int,int]


def _open_loop(image_fd, size, digest):
    """Allocate one new loop, never modify an existing mapping."""
    configured=None
    try:
        with ExitStack() as stack:
            ctl=os.open('/dev/loop-control',os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
            stack.callback(os.close,ctl)
            st=os.fstat(ctl)
            if not stat.S_ISCHR(st.st_mode) or (os.major(st.st_rdev),os.minor(st.st_rdev))!=(10,237):
                raise IsolationError('Wrong loop control device')
            number=fcntl.ioctl(ctl,LOOP_CTL_GET_FREE)
            if type(number) is not int or not 0<=number<=4095:
                raise IsolationError('Invalid free loop number')
            path=f'/dev/loop{number}'
            setup=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
            stack.callback(os.close,setup)
            st=os.fstat(setup)
            if not stat.S_ISBLK(st.st_mode) or os.major(st.st_rdev)!=7:
                raise IsolationError('Wrong loop block device')
            device=(os.major(st.st_rdev),os.minor(st.st_rdev))
            # Atomic configure fails if another process claimed it. No retry or CLR_FD
            # on a foreign device. AUTOCLEAR covers failures after configure.
            fcntl.ioctl(setup,LOOP_CONFIGURE,_config_payload(image_fd))
            configured=LoopHandle(-1,path,device)
            ro=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                checked,mapping=inspect.verify_loop_fd(ro,image_fd,size,digest)
                if checked!=device or mapping.number!=number:
                    raise IsolationError('Loop identity changed')
                return LoopHandle(ro,path,device)
            except BaseException:
                os.close(ro)
                raise
    except BaseException:
        if configured is not None:
            try:_check_detached(configured)
            except (OSError,IsolationError):
                raise IsolationError('Partial loop cleanup unconfirmed; discard VM') from None
        raise

def _check_detached(handle):
    fd=os.open(handle.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:inspect.verify_loop_detached(fd,handle.device)
    finally:os.close(fd)


class Resources:
    """Track only successful acquisitions, cleanup in reverse order.

    Continue best-effort cleanup after an individual error, but never report
    success when any unmount, FD close or detach verification failed. On any
    error the VM must be discarded; no forced unmount or foreign detach.
    """
    def __init__(self,kernel):
        self.kernel=kernel
        self.loops=[]
        self.mounts=[]
        self.roots=[]
        self.closed=False

    def cleanup(self):
        if self.closed:
            raise IsolationError('Cleanup cannot be repeated')
        self.closed=True
        failed=False
        for fd in reversed(self.roots):
            try:os.close(fd)
            except OSError:failed=True
        for target in reversed(self.mounts):
            try:self.kernel.unmount(target)
            except (OSError,IsolationError):failed=True
        for handle in reversed(self.loops):
            try:os.close(handle.fd)
            except OSError:failed=True
        for handle in reversed(self.loops):
            try:_check_detached(handle)
            except (OSError,IsolationError):failed=True
        if failed:
            raise IsolationError('VM cleanup unconfirmed; discard VM')


def _synthetic_probe():
    """Privileged code path for later manual acceptance, NOT run in v0.11.5."""
    _check_staging()
    kernel=Kernel()
    with ExitStack() as stack:
        origin=os.open('/proc/thread-self/ns/mnt',os.O_RDONLY|os.O_CLOEXEC)
        stack.callback(os.close,origin)
        before=inspect.namespace_id(origin)
        kernel.new_namespace()
        ns=os.open('/proc/thread-self/ns/mnt',os.O_RDONLY|os.O_CLOEXEC)
        stack.callback(os.close,ns)
        current=inspect.namespace_id(ns)
        if before==current:
            raise IsolationError('Namespace separation failed')
        # Only after proving separation, change recursive propagation.
        kernel.private()
        inspect.verify_namespace(before,current,inspect._mountinfo())
        _check_staging()
        trees=tuple(stack.enter_context(seal_snapshot_files({'fixture.txt':('sofia-vm-'+role+'\n').encode(),
                   'nested/empty.txt':b''})) for role in ROLES)
        images=tuple(stack.enter_context(build_romfs(t)) for t in trees)
        specs=[];pins=[]
        for role,tree,image in zip(ROLES,trees,images):
            desc=image.verify(tree)
            n=image.duplicate_verified(tree,desc['sha256']);stack.callback(os.close,n);pins.append(n)
            specs.append((VM_ROOT+'/'+role,desc['sha256'],desc['bytes'],tree.digest))
        resources=Resources(kernel)
        try:
            for spec,n in zip(specs,pins):
                target,digest,size,_=spec
                handle=_open_loop(n,size,digest);resources.loops.append(handle)
                kernel.mount_romfs(handle.fd,target);resources.mounts.append(target)
                root=os.open(target,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
                resources.roots.append(root)
            observed,receipts=inspect.inspect_mounts(origin,tuple(specs),tuple(pins),
                        tuple(h.fd for h in resources.loops),tuple(resources.roots),trees)
            if observed!=current:
                raise IsolationError('Inspection namespace changed')
        finally:
            resources.cleanup()
        inspect.verify_namespace_cleanup(ns,receipts)
        return {'synthetic_only':True,'mount_performed_in_disposable_vm':True,
                'tree_verified':True,'cleanup_observed':True,'execution_enabled':False}


def main(argv=None):
    try:
        _gate(sys.argv[1:] if argv is None else argv)
        result=_synthetic_probe()
    except (OSError,IsolationError,AttributeError):
        print('VM mount probe refused or unconfirmed; no release approval.',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True));return 0


if __name__=='__main__':
    raise SystemExit(main())
