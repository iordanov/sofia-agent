"""Offline guest-runtime preparation. No package install, kernel build, mount or boot.

The input is an independently inventoried, trusted staging tree expressed as bytes.
This deliberately restricted uncompressed newc profile is not a general extractor.
A complete runtime, dependency closure and boot acceptance remain separate gates.
"""
import hashlib
import os
import re
import stat
from .protocol import ProtocolError, fields, integer
from sofia.infrastructure.linux.filesystem import _open_beneath, ReadOnlyRoot
from sofia.infrastructure.linux.sealed_tree import _stamp, _no_xattrs
from .vm_initramfs import _entry

MAX_BASE = 128 * 1024 * 1024
MAX_FILES = 8192
# Conservative built-in profile for the x86_64 serial/ROMFS synthetic guest.
REQUIRED = ('64BIT', 'X86_64', 'BLK_DEV_INITRD', 'BINFMT_ELF', 'BINFMT_SCRIPT',
            'BLOCK', 'BLK_DEV_LOOP', 'ROMFS_FS', 'ROMFS_BACKED_BY_BLOCK',
            'DEVTMPFS', 'PROC_FS', 'SYSFS', 'TMPFS', 'UNIX', 'NET',
            'NAMESPACES', 'MEMFD_CREATE', 'SERIAL_8250', 'SERIAL_8250_CONSOLE',
            'TTY', 'PRINTK', 'MULTIUSER', 'SHMEM', 'EPOLL', 'FUTEX',
            'POSIX_TIMERS', 'IKCONFIG', 'IKCONFIG_PROC')
# Deliberately refuse module loading in the minimal acceptance profile.
DISABLED = ('MODULES', 'KEXEC', 'KEXEC_FILE', 'CMDLINE_BOOL', 'CMDLINE_OVERRIDE')
EMPTY = ('INITRAMFS_SOURCE',)
# Never start a live guest or mount even if this draft is booted accidentally.
INIT = b'#!/bin/sh\n# Sofia Agent v0.11.8-r1: live guest gate closed.\nprintf "%s\\n" "SOFIA_RUNTIME_PREPARATION_ONLY"\nexit 125\n'
DIRS = ('dev', 'proc', 'sys', 'run', 'tmp', 'opt')
PREFIXES = ('bin/', 'usr/bin/', 'lib/', 'lib64/', 'usr/lib/', 'usr/lib64/')


def kernel_config(raw):
    """Strictly parse actual final .config (not a requested Kconfig fragment)."""
    if type(raw) is not bytes or not 0 < len(raw) <= 2*1024*1024 or not raw.endswith(b'\n'):
        raise ProtocolError('Bounded final kernel config required')
    try: lines = raw.decode('ascii').split('\n')
    except UnicodeError: raise ProtocolError('Non-ASCII kernel config') from None
    if any(b<32 and b not in (9,10) or b==127 for b in raw):
        raise ProtocolError('Invalid kernel config')
    values = {}
    for line in lines:
        m = re.fullmatch(r'CONFIG_([A-Za-z0-9_]+)=(y|m|n|-?[0-9]+|0x[0-9a-fA-F]+|"(?:[^"\\]|\\.)*")', line)
        off = re.fullmatch(r'# CONFIG_([A-Za-z0-9_]+) is not set', line)
        if m: key, value = m.groups()
        elif off: key, value = off[1], 'n'
        elif not line or line.startswith('#') and not line.startswith('# CONFIG_'): continue
        else: raise ProtocolError('Malformed kernel config line')
        if key in values: raise ProtocolError('Duplicate kernel config symbol')
        values[key] = value
    # Absent disabled symbols may be invisible due to unmet dependencies; report them.
    return {'sha256': hashlib.sha256(raw).hexdigest(),
            'missing_or_not_builtin': ['CONFIG_'+k for k in REQUIRED if values.get(k) != 'y'],
            'forbidden_enabled': ['CONFIG_'+k for k in DISABLED if values.get(k, 'n') != 'n'],
            'missing_or_not_empty': ['CONFIG_'+k for k in EMPTY if values.get(k) != '""'],
            'disabled_not_reported': ['CONFIG_'+k for k in DISABLED if k not in values],
            'profile_satisfied': all(values.get(k)=='y' for k in REQUIRED) and all(values.get(k,'n')=='n' for k in DISABLED) and all(values.get(k)=='""' for k in EMPTY),
            'boot_verified': False, 'live_enabled': False}


def config_fragment():
    return (''.join('CONFIG_'+k+'=y\n' for k in REQUIRED) + ''.join('# CONFIG_'+k+' is not set\n' for k in DISABLED)
            + ''.join('CONFIG_'+k+'=""\n' for k in EMPTY))


def _path(path):
    if (type(path) is not str or len(path)>240 or not path.isascii() or
            not path.startswith(PREFIXES) or not all(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.+@-]*', p) for p in path.split('/'))):
        raise ProtocolError('Unsupported base runtime path')
    return path


def _validated(files):
    if type(files) is not dict or not 0<len(files)<=MAX_FILES:
        raise ProtocolError('Bounded runtime inventory required')
    total=0; dirs=set(DIRS)
    for path, pair in files.items():
        _path(path)
        if type(pair) is not tuple or len(pair)!=2:
            raise ProtocolError('Exact mode and bytes required')
        mode, raw=pair
        if type(mode) is not int or mode not in (0o444,0o555) or type(raw) is not bytes:
            raise ProtocolError('Only normalized regular files permitted')
        total+=len(raw)
        if total>MAX_BASE: raise ProtocolError('Base byte limit')
        parts=path.split('/')
        dirs.update('/'.join(parts[:i]) for i in range(1,len(parts)))
    if len(dirs)+len(files)>MAX_FILES or set(files)&dirs:
        raise ProtocolError('Base path collision or entry limit')
    # Minimum structural checks, deliberately not an ELF dependency verifier.
    for path in ('bin/sh','usr/bin/python3'):
        if path not in files or files[path][0]!=0o555 or not files[path][1].startswith(b'\x7fELF'):
            raise ProtocolError('Missing executable runtime entry')
    stdlib=False
    for path in files:
        if re.fullmatch(r'usr/lib(?:64)?/python3\.[0-9]+/os\.py',path):
            if path.removesuffix('os.py')+'encodings/__init__.py' in files: stdlib=True
    if not stdlib: raise ProtocolError('Missing Python standard-library markers')
    return dirs


def base_archive(files):
    """Build deterministic newc bytes from explicit trusted runtime file bytes.

    /init is fixed and inert. Links and devices are not allowed; independently
    resolve required runtime aliases in the staging tree before inventory review.
    """
    dirs=_validated(files); entries=dict(files);entries['init']=(0o555,INIT)
    out=[]
    for i,path in enumerate(sorted(dirs|entries.keys()),1):
        mode,raw=(stat.S_IFDIR|0o755,b'') if path in dirs else (stat.S_IFREG|entries[path][0],entries[path][1])
        out.append(_entry(path,mode,raw,i))
    out.append(_entry('TRAILER!!!',0,b'',len(out)+1))
    raw=b''.join(out);raw+=bytes((-len(raw))%512)
    if len(raw)>MAX_BASE: raise ProtocolError('Base archive limit')
    return raw


def verify_base(raw):
    """Independently parse, then compare the entire canonical base encoding."""
    if type(raw) is not bytes or not 0<len(raw)<=MAX_BASE or len(raw)%512:
        raise ProtocolError('Base archive format limit')
    seen=set();files={};pos=0;init=False
    while True:
        if len(seen)>MAX_FILES+1 or pos+110>len(raw) or raw[pos:pos+6]!=b'070701':
            raise ProtocolError('Invalid base newc header')
        head=raw[pos+6:pos+110]
        if re.fullmatch(rb'[0-9a-f]{104}',head) is None:raise ProtocolError('Invalid base newc fields')
        v=[int(head[i:i+8],16) for i in range(0,104,8)]
        mode,size,namesize=v[1],v[6],v[11]
        start=pos+110;end=start+namesize
        if not 1<=namesize<=256 or end>len(raw) or raw[end-1:end]!=b'\0':raise ProtocolError('Invalid base name')
        try:name=raw[start:end-1].decode('ascii')
        except UnicodeError:raise ProtocolError('Invalid base name') from None
        data=(end+3)&~3;nextpos=(data+size+3)&~3
        if nextpos>len(raw) or any(raw[end:data]) or any(raw[data+size:nextpos]):raise ProtocolError('Invalid base padding')
        if name=='TRAILER!!!':
            if size or mode or any(raw[nextpos:]):raise ProtocolError('Invalid base trailer')
            break
        if name in seen:raise ProtocolError('Duplicate base entry')
        seen.add(name)
        if mode in (stat.S_IFREG|0o444,stat.S_IFREG|0o555):
            content=raw[data:data+size]
            if name=='init':
                if mode!=stat.S_IFREG|0o555 or content!=INIT:raise ProtocolError('Live init refused')
                init=True
            else:files[_path(name)]=(mode&0o777,content)
        elif mode!=stat.S_IFDIR|0o755 or size:raise ProtocolError('Invalid base entry type')
        pos=nextpos
    if not init or base_archive(files)!=raw:raise ProtocolError('Noncanonical base archive')
    return files


def inventory(raw):
    """Manifest for review, not proof of a functioning or trusted runtime."""
    files=verify_base(raw)
    return {'base_sha256':hashlib.sha256(raw).hexdigest(), 'bytes':len(raw),
            'files':[{'path':path,'mode':mode,'bytes':len(content),'sha256':hashlib.sha256(content).hexdigest()}
                     for path,(mode,content) in sorted(files.items())],
            'inert_init_sha256':hashlib.sha256(INIT).hexdigest(), 'dependencies_verified':False,
            'boot_verified':False,'live_enabled':False,'execution_enabled':False}


def base_from_stage(root_fd, entries):
    """Use an independently approved list of exact file bytes, not a tree walk.

    Staging is a dedicated trusted offline build directory with no concurrent
    writers. Never point it at the host rootfs. Extra staged files are omitted.
    No archive extraction, package commands or writes are performed here.
    """
    root=os.fstat(root_fd)
    if not stat.S_ISDIR(root.st_mode) or root.st_uid!=os.geteuid() or root.st_mode&0o7022:
        raise ProtocolError('Private trusted staging directory required')
    if type(entries) is not list or not 0<len(entries)<=MAX_FILES:
        raise ProtocolError('Exact staged inventory required')
    files={};total=0
    for row in entries:
        fields(row,('path','mode','bytes','sha256'))
        path=_path(row['path']);mode=row['mode'];size=integer(row['bytes'],0,MAX_BASE)
        digest=row['sha256']
        if (path in files or type(mode) is not int or mode not in (0o444,0o555) or
                type(digest) is not str or re.fullmatch('[0-9a-f]{64}',digest) is None or total+size>MAX_BASE):
            raise ProtocolError('Invalid staged file record')
        total+=size;fd=_open_beneath(root_fd,path)
        try:
            before=os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid!=root.st_uid or before.st_nlink!=1 or
                    before.st_mode&0o7022 or before.st_mode&0o555!=mode or before.st_size!=size):
                raise ProtocolError('Staged file metadata mismatch')
            read_fd=os.open(f'/proc/self/fd/{fd}',os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK)
            try:
                if _stamp(os.fstat(read_fd))!=_stamp(before):raise ProtocolError('Staged file changed')
                _no_xattrs(read_fd)
                content=ReadOnlyRoot._read_fd(read_fd,before,size,digest)
                if len(content)!=size or _stamp(os.fstat(read_fd))!=_stamp(before):raise ProtocolError('Staged file changed')
                _no_xattrs(read_fd)
            finally:os.close(read_fd)
        finally:os.close(fd)
        files[path]=(mode,content)
    if _stamp(os.fstat(root_fd))!=_stamp(root):raise ProtocolError('Staging directory changed')
    return base_archive(files)
