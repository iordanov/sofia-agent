"""Deterministic sealed archive inputs for a future immutable-image builder.

These archives are NOT filesystem images or mountable sources. This module
never extracts, mounts, runs a builder, or launches a job. The future VM must
verify a real image and its mapped tree before it can be approved for mounting.
"""
from contextlib import ExitStack
from dataclasses import dataclass
import fcntl
import hashlib
import io
import os
import tarfile
from threading import RLock
from .sealed_tree import SealedTree, _NOEXEC, _SEALS, MAX_TOTAL, MAX_ENTRIES
from .filesystem import IsolationError

MAX_ARCHIVE=MAX_TOTAL+MAX_ENTRIES*4096+65536
_FACTORY=object()


def _hash_fd(fd, size):
    h=hashlib.sha256(); offset=0
    while offset<size:
        data=os.pread(fd,min(1024*1024,size-offset),offset)
        if not data:
            raise IsolationError('Truncated archive')
        h.update(data); offset+=len(data)
    return h.hexdigest()


class SealedArchive:
    """Immutable archive bytes with normalized metadata and bound tree digest."""
    def __init__(self, fd, size, digest, manifest, *, _factory=None):
        if _factory is not _FACTORY:
            raise IsolationError('Use sealed archive builder')
        self._fd=fd; self._size=size; self._digest=digest; self._manifest=manifest
        self._lock=RLock()

    def _check(self):
        if self._fd is None or fcntl.fcntl(self._fd,fcntl.F_GET_SEALS)&_SEALS!=_SEALS or os.fstat(self._fd).st_size!=self._size:
            raise IsolationError('Sealed archive unavailable')

    def descriptor(self):
        with self._lock:
            self._check()
            if _hash_fd(self._fd,self._size)!=self._digest:
                raise IsolationError('Archive digest mismatch')
            return {'format':'sofia-normalized-pax-v1','sha256':self._digest,'bytes':self._size,
                    'tree_manifest':self._manifest,'mountable':False}

    def duplicate(self):
        """Caller owns duplicate; kernel seals prohibit write/grow/shrink/exec-mode changes."""
        with self._lock:
            self._check()
            fd=os.open(f'/proc/self/fd/{self._fd}',os.O_RDONLY|os.O_CLOEXEC)
            if (os.fstat(fd).st_dev,os.fstat(fd).st_ino)!=(os.fstat(self._fd).st_dev,os.fstat(self._fd).st_ino):
                os.close(fd); raise IsolationError('Archive descriptor mismatch')
            return fd

    def close(self):
        with self._lock:
            if self._fd is not None:
                fd,self._fd=self._fd,None
                os.close(fd)

    def __enter__(self):
        self._check(); return self

    def __exit__(self,*exc):
        self.close()


def _info(name, mode, size=None):
    t=tarfile.TarInfo(name); t.mode=mode; t.uid=t.gid=0; t.uname=t.gname=''; t.mtime=0
    t.type=tarfile.DIRTYPE if size is None else tarfile.REGTYPE
    t.size=0 if size is None else size
    return t


def archive_tree(tree):
    """Serialize precisely the normalized captured tree, including empty dirs."""
    if type(tree) is not SealedTree:
        raise IsolationError('Verified sealed tree required')
    fd=None
    try:
        manifest=tree.digest
        fd=os.memfd_create('sofia-offline-mount-input',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING|_NOEXEC)
        with os.fdopen(os.dup(fd),'wb') as stream:
            with tarfile.open(fileobj=stream,mode='w|',format=tarfile.PAX_FORMAT) as tar:
                tar.addfile(_info('.',tree.root_mode))
                for entry in tree.entries:
                    info=_info(entry.path,entry.mode,entry.size)
                    tar.addfile(info,None if entry.size is None else io.BytesIO(tree.read(entry.path)))
                if stream.tell()>MAX_ARCHIVE:
                    raise IsolationError('Archive quota exceeded')
        size=os.fstat(fd).st_size
        if not 0<size<=MAX_ARCHIVE or tree.digest!=manifest:
            raise IsolationError('Archive input changed or quota exceeded')
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,_SEALS)
        result=SealedArchive(fd,size,_hash_fd(fd,size),manifest,_factory=_FACTORY)
        result._check(); fd=None; return result
    except (OSError,AttributeError,tarfile.TarError):
        raise IsolationError('Immutable archive preparation failed') from None
    finally:
        if fd is not None:
            os.close(fd)


@dataclass(frozen=True,slots=True)
class MountSourceBundle:
    """Two archives; no mutable path is a source and no live mount is authorized."""
    snapshot: SealedArchive
    rootfs: SealedArchive

    def close(self):
        self.snapshot.close(); self.rootfs.close()

    def __enter__(self):
        self.snapshot._check(); self.rootfs._check(); return self

    def __exit__(self,*exc):
        self.close()


def prepare_archives(snapshot, rootfs):
    with ExitStack() as stack:
        s=stack.enter_context(archive_tree(snapshot)); r=stack.enter_context(archive_tree(rootfs))
        bundle=MountSourceBundle(s,r)
        stack.pop_all()
        return bundle
