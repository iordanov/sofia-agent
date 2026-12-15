"""Offline guest asset plans and manifest-bound staging. Never starts a process.

Package provenance and source/toolchain reviews are external requirements.
Inputs are private, pre-extracted, reviewed files, never a host root filesystem.
"""
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import stat
from pathlib import PurePosixPath

from sofia.adapters.outbound.development.manifest import canonical
from sofia.infrastructure.linux.filesystem import _open_beneath, ReadOnlyRoot
from sofia.infrastructure.linux.sealed_tree import _stamp, _no_xattrs
from .protocol import ProtocolError, fields, integer, _pairs, _constant, _wire_integer
from .vm_acceptance import _digest
from .vm_runtime import _path, base_archive, MAX_BASE, MAX_FILES
from .vm_elf import review_base
from .vm_provision_runtime import decode_manifest, MAX_MANIFEST


MAX_SPEC = 8 * 1024**2
_COMPONENT = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.+@-]*')


def _relative(path):
    if (type(path) is not str or not 0 < len(path) <= 240 or
            not path.isascii() or not all(_COMPONENT.fullmatch(p) for p in path.split('/'))):
        raise ProtocolError('Canonical relative package path required')
    return path


def kernel_build_plan(workspace, fragment, source_sha256, toolchain_sha256, epoch, jobs=2, *, fragment_sha256):
    """Fixed argv and environment, for human-reviewed execution on a build host.

    This is data, not an execution adapter. Both builds use the same paths,
    after saving the first output and recreating an empty build directory.
    """
    for value in (workspace, fragment):
        if (type(value) is not str or not value.startswith('/') or
                len(value)>512 or not value.isascii() or
                not all(_COMPONENT.fullmatch(p) for p in value[1:].split('/'))):
            raise ProtocolError('Canonical absolute build paths required')
    if not workspace.startswith(('/home/', '/tmp/', '/var/tmp/')) or len(PurePosixPath(workspace).parts)<4:
        raise ProtocolError('Dedicated private workspace required')
    if fragment == workspace or fragment.startswith(workspace+'/'):
        raise ProtocolError('Keep reviewed fragment outside build workspace')
    _digest(source_sha256); _digest(toolchain_sha256); _digest(fragment_sha256)
    integer(epoch,0,2**32-1); integer(jobs,1,24)
    src=workspace+'/source'; out=workspace+'/build'
    env={'PATH':'/usr/bin:/bin','HOME':workspace+'/home','TMPDIR':workspace+'/tmp',
         'LC_ALL':'C','TZ':'UTC','SOURCE_DATE_EPOCH':str(epoch),
         'KBUILD_BUILD_TIMESTAMP':datetime.fromtimestamp(epoch,timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
         'KBUILD_BUILD_USER':'sofia','KBUILD_BUILD_HOST':'offline','KBUILD_BUILD_VERSION':'1',
         'KCONFIG_NOTIMESTAMP':'1','LOCALVERSION':'', 'CC':'gcc','HOSTCC':'gcc', 'LD':'ld'}
    make=['/usr/bin/make','-C',src,'O='+out,'ARCH=x86_64','CC=gcc','HOSTCC=gcc','LD=ld']
    configure=[make+['x86_64_defconfig'],['/bin/bash',src+'/scripts/kconfig/merge_config.sh','-m','-O',out,out+'/.config',fragment],
               [src+'/scripts/config','--file',out+'/.config','--set-str','LOCALVERSION','-sofia-guest','--disable','LOCALVERSION_AUTO','--set-str','BUILD_SALT','sofia-guest','--disable','IKHEADERS'],
               make+['olddefconfig']]
    return {'version':1,'workspace':workspace,'source_sha256':source_sha256,'toolchain_sha256':toolchain_sha256,
            'fragment_sha256':fragment_sha256,'environment':env,'configure_argv':configure,'build_argv':make+['-j'+str(jobs),'bzImage'],
            'config':out+'/.config','kernel':out+'/arch/x86/boot/bzImage',
            'requires_independent_review':True,'source_provenance_verified':False,
            'toolchain_verified':False,'build_performed':False,'boot_verified':False,
            'vm_started':False,'mount_performed':False,'live_enabled':False,'execution_enabled':False}


def _spec(spec):
    fields(spec,('version','kernel_source_sha256','toolchain_sha256','kernel_sha256','kernel_config_sha256','packages','files'))
    if type(spec['version']) is not int or spec['version']!=1:
        raise ProtocolError('Unsupported stage plan version')
    for key in ('kernel_source_sha256','toolchain_sha256','kernel_sha256','kernel_config_sha256'):
        _digest(spec[key])
    packages=spec['packages']
    if type(packages) is not dict or not 0<len(packages)<=256:
        raise ProtocolError('Explicit package artifact inventory required')
    for name,digest in packages.items():
        if not isinstance(name,str) or not _COMPONENT.fullmatch(name) or len(name)>100:
            raise ProtocolError('Invalid package label')
        _digest(digest)
    rows=spec['files']
    if type(rows) is not list or not 0<len(rows)<=MAX_FILES:
        raise ProtocolError('Explicit runtime file mapping required')
    paths=set(); used=set(); total=0
    for row in rows:
        fields(row,('package','source','path','mode','bytes','sha256'))
        if type(row['package']) is not str or row['package'] not in packages:
            raise ProtocolError('Unknown package label')
        used.add(row['package']); _relative(row['source']); path=_path(row['path']); _digest(row['sha256'])
        total+=integer(row['bytes'],0,MAX_BASE)
        if path in paths or type(row['mode']) is not int or row['mode'] not in (0o444,0o555) or total>MAX_BASE:
            raise ProtocolError('Invalid stage file mapping')
        paths.add(path)
    if used!=set(packages) or any('/'.join(p.split('/')[:i]) in paths for p in paths for i in range(1,len(p.split('/')))):
        raise ProtocolError('Unused package or path collision')
    return spec


def decode_stage_plan(raw):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_SPEC:
        raise ProtocolError('Stage plan byte limit')
    try:
        spec=json.loads(raw.decode('ascii'),object_pairs_hook=_pairs,parse_constant=_constant,
                        parse_float=_constant,parse_int=_wire_integer)
        _spec(spec)
        if canonical(spec)!=raw:
            raise ProtocolError('Canonical stage plan required')
        return spec
    except (ValueError,TypeError,UnicodeError,RecursionError):
        raise ProtocolError('Invalid stage plan') from None


def _private(fd):
    s=os.fstat(fd)
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700:
        raise ProtocolError('Dedicated 0700 directory required')
    return s


def _load(root_fd,row,*,candidate_limit=None):
    path=row['package']+'/'+row['source']; pin=_open_beneath(root_fd,path)
    try:
        before=os.fstat(pin)
        size=before.st_size if candidate_limit is not None else row['bytes']
        expected=None if candidate_limit is not None else row['sha256']
        if candidate_limit is not None and not 0<=size<=candidate_limit:
            raise ProtocolError('Candidate byte limit')
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid() or before.st_nlink!=1 or
                before.st_mode&0o7022 or before.st_size!=size or
                (row['mode']==0o555 and before.st_mode&0o111!=0o111)):
            raise ProtocolError('Reviewed package file metadata mismatch')
        fd=os.open(f'/proc/self/fd/{pin}',os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK)
        try:
            if _stamp(os.fstat(fd))!=_stamp(before): raise ProtocolError('Package file changed')
            _no_xattrs(fd)
            raw=ReadOnlyRoot._read_fd(fd,before,size,expected)
            if len(raw)!=size or _stamp(os.fstat(fd))!=_stamp(before):
                raise ProtocolError('Package file changed')
            _no_xattrs(fd)
            return raw
        finally: os.close(fd)
    finally: os.close(pin)


def _mapping(mapping):
    fields(mapping,('version','kernel_source_sha256','toolchain_sha256','kernel_sha256','kernel_config_sha256','packages','files'))
    if type(mapping['files']) is not list or not 0<len(mapping['files'])<=MAX_FILES:
        raise ProtocolError('Explicit runtime file mapping required')
    rows=[]
    for row in mapping['files']:
        fields(row,('package','source','path','mode'))
        rows.append(dict(row,bytes=0,sha256='0'*64))
    return _spec(dict(mapping,files=rows))


def decode_mapping(raw):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_SPEC:
        raise ProtocolError('Mapping byte limit')
    try:
        obj=json.loads(raw.decode('ascii'),object_pairs_hook=_pairs,parse_constant=_constant,
                       parse_float=_constant,parse_int=_wire_integer)
        _mapping(obj)
        if canonical(obj)!=raw: raise ProtocolError('Canonical mapping required')
        return obj
    except (ValueError,TypeError,UnicodeError,RecursionError):
        raise ProtocolError('Invalid mapping') from None


def candidate_stage_plan(root_fd,mapping):
    """Inventory only the named files. This is a candidate, not an approval.

    An independent reviewer must compare package provenance, expected paths,
    bytes and the complete plan digest before calling materialize_stage.
    """
    root=_private(root_fd); spec=_mapping(mapping); total=0
    for row in spec['files']:
        raw=_load(root_fd,row,candidate_limit=MAX_BASE-total)
        total+=len(raw); row['bytes']=len(raw); row['sha256']=hashlib.sha256(raw).hexdigest()
    if _stamp(os.fstat(root_fd))!=_stamp(root):
        raise ProtocolError('Package inbox changed')
    spec['files'].sort(key=lambda row:row['path'])
    _spec(spec)
    if len(canonical(spec))>MAX_SPEC: raise ProtocolError('Stage plan byte limit')
    return spec


def review_stage(root_fd,spec,expected_sha256):
    """Validate complete mapped bytes and static graph before any output writes."""
    root=_private(root_fd); _spec(spec); _digest(expected_sha256)
    if hashlib.sha256(canonical(spec)).hexdigest()!=expected_sha256:
        raise ProtocolError('Independent stage plan digest mismatch')
    files={}
    for row in spec['files']:
        files[row['path']]=(row['mode'],_load(root_fd,row))
    if _stamp(os.fstat(root_fd))!=_stamp(root):
        raise ProtocolError('Package inbox changed')
    base=base_archive(files); graph=review_base(base)
    manifest={k:spec[k] for k in ('version','kernel_source_sha256','toolchain_sha256','kernel_sha256','kernel_config_sha256')}
    manifest['files']=[{'path':p,'mode':m,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()} for p,(m,b) in sorted(files.items())]
    raw=canonical(manifest); decode_manifest(raw)
    report={'version':1,'stage_plan_sha256':expected_sha256,'runtime_manifest_sha256':hashlib.sha256(raw).hexdigest(),
            'candidate_base_sha256':hashlib.sha256(base).hexdigest(),'files':len(files),
            'elf_files':len(graph['elf_files']),'static_graph_verified':True,'package_provenance_verified':False,
            'runtime_dependency_closure_verified':False,'boot_verified':False,'vm_started':False,
            'mount_performed':False,'live_enabled':False,'execution_enabled':False}
    return files,raw,report


def _write(fd,name,raw,mode=0o600):
    dst=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
    with os.fdopen(dst,'wb') as f:
        f.write(raw); f.flush(); os.fchmod(f.fileno(),mode); os.fsync(f.fileno())
    os.fsync(fd)


def _write_path(root,path,raw,mode):
    fd=os.dup(root)
    try:
        parts=path.split('/')
        for part in parts[:-1]:
            try:
                os.mkdir(part,0o700,dir_fd=fd); os.fsync(fd)
            except FileExistsError: pass
            new=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd); fd=new; _private(fd)
        _write(fd,parts[-1],raw,mode)
    finally: os.close(fd)


def materialize_stage(root_fd,out_fd,spec,expected_sha256):
    """Exclusive output. Partial output has no completion receipt; never reuse it."""
    a=_private(root_fd); b=_private(out_fd)
    if (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) or os.listdir(out_fd):
        raise ProtocolError('New empty distinct output required')
    files,manifest,report=review_stage(root_fd,spec,expected_sha256)
    os.mkdir('stage',0o700,dir_fd=out_fd)
    stage=os.open('stage',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=out_fd)
    try:
        for path,(mode,raw) in sorted(files.items()): _write_path(stage,path,raw,mode)
        # Verify exact output through the existing r1 descriptor-relative packer.
        from .vm_runtime import base_from_stage
        verified=base_from_stage(stage,decode_manifest(manifest)['files'])
        if hashlib.sha256(verified).hexdigest()!=report['candidate_base_sha256']:
            raise ProtocolError('Staged bytes differ from reviewed candidate')
        os.fsync(stage)
    finally: os.close(stage)
    _write(out_fd,'runtime-manifest.json',manifest)
    _write(out_fd,'stage-review.json',canonical(report)+b'\n')
    return report
