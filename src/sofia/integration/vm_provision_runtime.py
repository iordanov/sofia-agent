"""Offline assembly of independently reviewed runtime bytes. No boot or build subprocess."""
import hashlib
import json
import struct
from .protocol import ProtocolError, fields, integer, _pairs, _constant, _wire_integer
from .vm_runtime import kernel_config, base_from_stage, inventory, MAX_FILES, MAX_BASE, _path
from .vm_elf import review_base
from .vm_acceptance import MAX_BOOT, _digest
from sofia.adapters.outbound.development.manifest import canonical


MAX_MANIFEST = 4*1024**2


def _manifest(m):
    fields(m,('version','files','kernel_source_sha256','toolchain_sha256','kernel_sha256','kernel_config_sha256'))
    if type(m['version']) is not int or m['version']!=1 or type(m['files']) is not list or not 0<len(m['files'])<=MAX_FILES:
        raise ProtocolError('Unsupported runtime manifest')
    for k in ('kernel_source_sha256','toolchain_sha256','kernel_sha256','kernel_config_sha256'):_digest(m[k])
    seen=set();total=0
    for row in m['files']:
        fields(row,('path','mode','bytes','sha256'))
        path=_path(row['path']);size=integer(row['bytes'],0,MAX_BASE);total+=size
        if path in seen or type(row['mode']) is not int or row['mode'] not in (0o444,0o555) or total>MAX_BASE:
            raise ProtocolError('Invalid runtime file record')
        seen.add(path);_digest(row['sha256'])
    return m


def decode_manifest(raw):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_MANIFEST:
        raise ProtocolError('Runtime manifest byte limit')
    try:
        data=json.loads(raw.decode('ascii'),object_pairs_hook=_pairs,parse_constant=_constant,
                        parse_float=_constant,parse_int=_wire_integer)
        _manifest(data)
        if canonical(data)!=raw:raise ProtocolError('Canonical runtime manifest required')
        return data
    except (ValueError,TypeError,UnicodeError,RecursionError):
        raise ProtocolError('Invalid runtime manifest') from None


def kernel_pair(config_a,config_b,image_a,image_b):
    """Two equal build artifacts plus final profile and basic x86 boot header.

    Equal bytes do not prove independent builds or genuine kernel provenance.
    """
    for raw in (image_a,image_b):
        if (type(raw) is not bytes or not 4096<=len(raw)<=MAX_BOOT or raw[0x1fe:0x200]!=b'\x55\xaa' or
                raw[0x202:0x206]!=b'HdrS' or struct.unpack_from('<H',raw,0x206)[0]<0x20c or
                not raw[0x211]&1 or not struct.unpack_from('<H',raw,0x236)[0]&1):
            raise ProtocolError('Unsupported x86 boot image header')
        setup=(raw[0x1f1] or 4)+1
        if setup*512>=len(raw):raise ProtocolError('Truncated x86 boot image')
    ca=kernel_config(config_a);cb=kernel_config(config_b)
    if not ca['profile_satisfied'] or ca!=cb or config_a!=config_b or image_a!=image_b:
        raise ProtocolError('Kernel profile or repeat build mismatch')
    return {'config_sha256':ca['sha256'],'kernel_sha256':hashlib.sha256(image_a).hexdigest(),
            'bytes':len(image_a),'repeat_bytes_equal':True,'provenance_verified':False,
            'boot_verified':False,'live_enabled':False,'execution_enabled':False}


def prepare_runtime(root_fd,manifest,expected_sha256,config_a,config_b,image_a,image_b):
    """Build bytes from an explicitly approved manifest, not from host discovery."""
    _digest(expected_sha256)
    _manifest(manifest)
    if hashlib.sha256(canonical(manifest)).hexdigest()!=expected_sha256:
        raise ProtocolError('Independent runtime manifest digest mismatch')
    k=kernel_pair(config_a,config_b,image_a,image_b)
    if k['kernel_sha256']!=manifest['kernel_sha256'] or k['config_sha256']!=manifest['kernel_config_sha256']:
        raise ProtocolError('Kernel bytes differ from reviewed manifest')
    raw=base_from_stage(root_fd,manifest['files'])
    graph=review_base(raw)
    return raw,{'version':1,'manifest_sha256':expected_sha256,'kernel':k,'base':inventory(raw),'elf_review':graph,
                'runtime_dependency_closure_verified':False,'boot_verified':False,'vm_started':False,
                'mount_performed':False,'live_enabled':False,'execution_enabled':False}
