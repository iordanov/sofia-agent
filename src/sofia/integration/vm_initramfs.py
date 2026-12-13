"""Deterministic newc overlay for a separately approved bootable guest runtime.

No archive extraction, base runtime installation, mounts or host file writes.
Only explicit trusted source bytes are accepted; never project input.
"""
import re
import stat
from .protocol import ProtocolError

MAX_SOURCE=4*1024*1024
MAX_FILES=512
SCRIPTS=('vm_mount_probe.py','vm_provisioner_probe.py','vm_guest_acceptance.py')


def _name(name):
    if type(name) is not str or len(name)>240 or not name.isascii():
        raise ProtocolError('Invalid overlay path')
    if name.startswith('src/sofia/') and name.endswith('.py'):
        parts=name.split('/')
        if all(re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.-]*',p) and p not in ('.','..') for p in parts):
            return 'opt/sofia/'+name
    if name in tuple('deployment/gentoo/'+s for s in SCRIPTS):
        return 'opt/sofia/'+name
    raise ProtocolError('Only registered Sofia Python source allowed')


def _entry(name, mode, raw, inode):
    path=name.encode('ascii')+b'\0'
    values=(inode,mode,0,0,1,0,len(raw),0,0,0,0,len(path),0)
    head=b'070701'+b''.join(f'{v:08x}'.encode('ascii') for v in values)+path
    return head+bytes((-len(head))%4)+raw+bytes((-len(raw))%4)


def overlay(files):
    """newc, normalized owner 0:0, mtime 0, sorted entries, no links/devices."""
    if type(files) is not dict or not 0<len(files)<=MAX_FILES:
        raise ProtocolError('Bounded source map required')
    paths={};dirs=set();total=0
    for name,raw in files.items():
        path=_name(name)
        if type(raw) is not bytes or len(raw)>MAX_SOURCE or total+len(raw)>MAX_SOURCE:
            raise ProtocolError('Overlay byte limit')
        total+=len(raw);paths[path]=raw
        parts=path.split('/')
        dirs.update('/'.join(parts[:i]) for i in range(1,len(parts)))
    if set(paths)&dirs or not all('opt/sofia/deployment/gentoo/'+s in paths for s in SCRIPTS) or 'opt/sofia/src/sofia/__init__.py' not in paths:
        raise ProtocolError('Incomplete or colliding overlay')
    out=[];inode=1
    for path in sorted(dirs|set(paths)):
        mode=(stat.S_IFDIR|0o755) if path in dirs else (stat.S_IFREG|0o444)
        out.append(_entry(path,mode,paths.get(path,b''),inode));inode+=1
    out.append(_entry('TRAILER!!!',0,b'',inode))
    raw=b''.join(out)
    return raw+bytes((-len(raw))%512)


def verify_overlay(raw):
    """Independent bounded newc parse followed by exact canonical reconstruction.

    This checks the source overlay, not the externally supplied base runtime.
    """
    if type(raw) is not bytes or not 0<len(raw)<=MAX_SOURCE+1024*1024 or len(raw)%512:
        raise ProtocolError('Overlay format limit')
    files={};seen=set();pos=0
    while True:
        if len(seen)>MAX_FILES*16 or pos+110>len(raw) or raw[pos:pos+6]!=b'070701':
            raise ProtocolError('Invalid newc header')
        head=raw[pos+6:pos+110]
        if re.fullmatch(b'[0-9a-f]{104}',head) is None:raise ProtocolError('Invalid newc fields')
        v=[int(head[i:i+8],16) for i in range(0,104,8)]
        mode,size,namesize=v[1],v[6],v[11]
        start=pos+110;end=start+namesize
        if not 1<=namesize<=256 or end>len(raw) or raw[end-1:end]!=b'\0':raise ProtocolError('Invalid newc name')
        try:name=raw[start:end-1].decode('ascii')
        except UnicodeError:raise ProtocolError('Invalid newc name') from None
        data=(end+3)&~3;nextpos=(data+size+3)&~3
        if nextpos>len(raw) or any(raw[end:data]) or any(raw[data+size:nextpos]):raise ProtocolError('Invalid newc padding')
        if name=='TRAILER!!!':
            if size or mode or any(raw[nextpos:]):raise ProtocolError('Invalid newc trailer')
            break
        if name in seen:raise ProtocolError('Duplicate newc entry')
        seen.add(name)
        if mode==stat.S_IFREG|0o444:
            if not name.startswith('opt/sofia/') or _name(name.removeprefix('opt/sofia/'))!=name:
                raise ProtocolError('Unexpected newc path')
            files[name.removeprefix('opt/sofia/')]=raw[data:data+size]
        elif mode!=stat.S_IFDIR|0o755 or size:
            raise ProtocolError('Unexpected newc entry type')
        pos=nextpos
    if overlay(files)!=raw:raise ProtocolError('Noncanonical source overlay')
    return files
