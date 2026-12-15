"""Offline filesystem image tests; no mounts, external builders or execution."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import sqlite3
import struct
import pytest
from sofia.adapters.outbound.development.manifest import canonical
from sofia.infrastructure.linux import romfs_image as builder
from sofia.infrastructure.linux.romfs_verify import verify_romfs
from sofia.infrastructure.linux.sealed_tree import seal_snapshot_files, _SEALS, _NOEXEC
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.integration.image_contract import (build_images, prepare_image_review, pin_images,
    ImageBundle, validate_image_review)
from sofia.integration.fence_sync import WorkerFenceService
from sofia.integration.protocol import ProtocolError
from test_sealed_materialization import bundle, physical_ledger, capture, write
from test_fence_synchronization import req, reopen

ERR=(ValueError,RuntimeError,sqlite3.Error)


@contextmanager
def candidate(raw, sealed=True):
    fd=os.memfd_create('test-image',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING|_NOEXEC)
    try:
        os.write(fd,raw)
        if sealed:fcntl.fcntl(fd,fcntl.F_ADD_SEALS,_SEALS)
        yield fd
    finally:os.close(fd)


def raw_bytes(image,tree):
    with image._lock:
        d=image.verify(tree)
        return os.pread(image._fd,d['bytes'],0)


def rechecksum(raw,at,n):
    raw[at+12:at+16]=b'\0'*4
    total=sum(struct.unpack('>'+str(n//4)+'I',raw[at:at+n]))
    raw[at+12:at+16]=((-total)&0xffffffff).to_bytes(4,'big')


def fixture_image():
    # root @32, '..' @64, a @96, 600 bytes payload @128, aligned to 736.
    return seal_snapshot_files({'a':b'A'*600,'z':b'Z'})


@pytest.mark.parametrize('files',[{}, {'empty':b''}, {'src/main.asm':b'ld a,1\n'},
    {'a/x':b'', 'a/y':b'xyz','a-b':b'x','z':b'1'}, {'x'*127:b'long'},
    {'a/'*31+'x':b'deep'}, {'bin':bytes(range(256))*257}])
def test_image_roundtrip(files):
    with seal_snapshot_files(files) as t, builder.build_romfs(t) as i:
        d=i.verify(t);raw=raw_bytes(i,t)
        assert raw[:8]==b'-rom1fs-' and len(raw)%1024==0
        assert d['entries']==len(t.entries) and d['payload_bytes']==sum(map(len,files.values()))
        assert d['tree_manifest']==t.digest and d['sha256']==hashlib.sha256(raw).hexdigest()
        assert d['execution_enabled'] is False and d['mount_verified_live'] is False
        with candidate(raw) as fd:assert verify_romfs(fd,t,d['sha256'])==d


def test_determinism():
    files={'z':b'z','a/c':b'c','a/b':b'b','a-a':b'k'}
    with seal_snapshot_files(files) as a,seal_snapshot_files(dict(reversed(list(files.items())))) as b:
        with builder.build_romfs(a) as x,builder.build_romfs(b) as y:
            assert raw_bytes(x,a)==raw_bytes(y,b)


def test_empty_dirs_and_executable_file(tmp_path):
    p=tmp_path/'tree';p.mkdir();(p/'empty').mkdir();write(p/'bin/real',Path('/usr/bin/true').read_bytes(),0o755)
    for directory in (p, p/'empty', p/'bin'):
        directory.chmod(0o755)
    with capture(p) as t,builder.build_romfs(t) as i:
        assert i.verify(t)['entries']==3
        assert b'ELF' in raw_bytes(i,t)
        assert t.entry('bin/real').mode==0o555


@pytest.mark.parametrize('mode',[0o400,0o500,0o540,0o450])
def test_unrepresentable_file_modes(tmp_path,mode):
    p=tmp_path/'tree';p.mkdir();write(p/'private',b'x',mode)
    p.chmod(0o755)  # Only the file mode should cause rejection.
    with capture(p) as t,pytest.raises(IsolationError):builder.build_romfs(t)


@pytest.mark.parametrize('mode',[0o700,0o750])
def test_unrepresentable_directory_modes(tmp_path,mode):
    p=tmp_path/'tree';p.mkdir(mode=mode)
    p.chmod(mode)
    with capture(p) as t,pytest.raises(IsolationError):builder.build_romfs(t)


def test_long_name_refused():
    with seal_snapshot_files({'a'*128:b'x'}) as t,pytest.raises(IsolationError):builder.build_romfs(t)


def test_immutable_bytes_and_pinned_fd():
    with fixture_image() as t,builder.build_romfs(t) as i:
        d=i.verify(t);fd=i.duplicate_verified(t,d['sha256'])
        try:
            assert fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY
            assert fcntl.fcntl(fd,fcntl.F_GET_SEALS)&_SEALS==_SEALS
            assert fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC
            for mutate in (lambda:os.pwrite(i._fd,b'X',0),lambda:os.ftruncate(i._fd,0),
                           lambda:os.ftruncate(i._fd,4096),lambda:os.fchmod(i._fd,0o700),
                           lambda:mmap.mmap(i._fd,1024,access=mmap.ACCESS_WRITE)):
                with pytest.raises(OSError):mutate()
            i.close()
            assert verify_romfs(fd,t,d['sha256'])==d
            with pytest.raises(IsolationError):i.verify(t)
        finally:os.close(fd)


def test_unsealed_candidate_and_wrong_digest():
    with fixture_image() as t,builder.build_romfs(t) as i:
        raw=raw_bytes(i,t);d=hashlib.sha256(raw).hexdigest()
        with candidate(raw,False) as fd,pytest.raises(IsolationError):verify_romfs(fd,t,d)
        with candidate(raw) as fd,pytest.raises(IsolationError):verify_romfs(fd,t,'0'*64)
        with pytest.raises(IsolationError):i.duplicate_verified(t,'0'*64)
        with pytest.raises(IsolationError):verify_romfs(True,t,d)
        with pytest.raises(IsolationError):verify_romfs(-1,t,d)


@pytest.mark.parametrize('edit', ['magic','size','volume','super_checksum','meta_checksum','payload',
    'padding','unreachable','wrong_type','wrong_size','hardlink','back_pointer','skip','bad_dotdot',
    'directory_as_file','name','mode','name_padding','file_padding','unaligned_spec','truncated','extra_block'])
def test_corruption_even_with_new_image_hash(edit):
    with fixture_image() as t,builder.build_romfs(t) as i:
        raw=bytearray(raw_bytes(i,t));full=int.from_bytes(raw[8:12],'big')
        if edit=='magic':raw[0]^=1
        elif edit=='size':raw[11]^=1
        elif edit=='volume':raw[17]^=1
        elif edit=='super_checksum':raw[12]^=1
        elif edit=='meta_checksum':raw[108]^=1
        elif edit=='payload':raw[700]^=1
        elif edit=='padding':raw[-1]=1
        elif edit=='unreachable':raw[8:12]=(full+16).to_bytes(4,'big')
        elif edit=='wrong_type':raw[99]=raw[99]&0xf0|3;rechecksum(raw,96,32)
        elif edit=='wrong_size':raw[104:108]=(599).to_bytes(4,'big');rechecksum(raw,96,32)
        elif edit=='hardlink':raw[99]&=0xf0;raw[100:104]=(32).to_bytes(4,'big');rechecksum(raw,96,32)
        elif edit=='back_pointer':raw[96:100]=(64|2).to_bytes(4,'big');rechecksum(raw,96,32)
        elif edit=='skip':raw[64:68]=b'\0'*4;rechecksum(raw,64,32)
        elif edit=='bad_dotdot':raw[68:72]=(96).to_bytes(4,'big');rechecksum(raw,64,32)
        elif edit=='directory_as_file':raw[35]=raw[35]&0xf0|2;rechecksum(raw,32,32)
        elif edit=='name':raw[112]=ord('b');rechecksum(raw,96,32)
        elif edit=='mode':raw[99]|=8;rechecksum(raw,96,32)
        elif edit=='name_padding':raw[114]=1;rechecksum(raw,96,32)
        elif edit=='file_padding':raw[728]=1
        elif edit=='unaligned_spec':raw[36:40]=(33).to_bytes(4,'big');rechecksum(raw,32,32)
        elif edit=='truncated':raw=raw[:-16]
        elif edit=='extra_block':raw.extend(b'\0'*1024)
        # Repair the superblock checksum except when this is the test target.
        if edit not in ('super_checksum','truncated','size'):
            rechecksum(raw,0,min(int.from_bytes(raw[8:12],'big'),512))
        raw=bytes(raw)
        with candidate(raw) as fd,pytest.raises(IsolationError):
            verify_romfs(fd,t,hashlib.sha256(raw).hexdigest())


@pytest.mark.parametrize('files',[{'a':b'A'*600}, {'a':b'B'*600,'z':b'Z'}, {'a':b'A'*600,'z':b'Z','extra':b''}])
def test_valid_different_image_refused(files):
    with fixture_image() as t,seal_snapshot_files(files) as wrong,builder.build_romfs(wrong) as i:
        with pytest.raises(IsolationError):i.verify(t)


def test_no_builder_subprocess_or_mount_and_fail_closed(monkeypatch):
    with fixture_image() as t:
        monkeypatch.setattr(os,'memfd_create',lambda *a: (_ for _ in ()).throw(OSError('not supported')))
        with pytest.raises(IsolationError):builder.build_romfs(t)


def test_read_only_file_path_replacement(tmp_path):
    p=tmp_path/'root';p.mkdir();write(p/'bin',b'first',0o755)
    p.chmod(0o755)
    with capture(p) as t,builder.build_romfs(t) as i:
        first=i.verify(t);(p/'bin').unlink();write(p/'bin',b'other',0o755)
        assert i.verify(t)==first
        with capture(p) as newer,pytest.raises(IsolationError):i.verify(newer)


def test_image_review_all_roles(bundle):
    args,_,_=bundle
    with build_images(*args[2:5]) as i:
        r=prepare_image_review(i,*args);d=json.loads(r.raw)
        assert d['job']==args[0].digest.value
        assert d['image_attestation']['host_runtime_attested'] is False
        for k,t in zip(('snapshot','rootfs','launcher'),args[2:5]):
            assert d['image_attestation']['images'][k]==getattr(i,k).verify(t)
        with pin_images(r,i,*args[2:5]) as p:
            assert len(p.fds)==3
            for fd in p.fds:assert os.pread(fd,8,0)==b'-rom1fs-'
        with pytest.raises(ProtocolError):p.fds
        with pytest.raises(ProtocolError):prepare_image_review(None,*args)


@pytest.mark.parametrize('field,value',[('sha256','x'),('tree_manifest','a'*64),('format','tar'),('bytes',1025),
    ('entries',True),('payload_bytes',2**40),('sealed',False),('mount_verified_live',True),('execution_enabled',True)])
def test_malformed_image_review(bundle,field,value):
    args,_,_=bundle
    with build_images(*args[2:5]) as i:
        d=json.loads(prepare_image_review(i,*args).raw)
        d['image_attestation']['images']['snapshot'][field]=value
        with pytest.raises(ERR):validate_image_review(d,True)


@pytest.mark.parametrize('field,value',[('host_runtime_attested',True),('version',True),('execution_enabled',True),('mount_verified_live',True)])
def test_attestation_must_be_offline(bundle,field,value):
    args,_,_=bundle
    with build_images(*args[2:5]) as i:
        d=json.loads(prepare_image_review(i,*args).raw);d['image_attestation'][field]=value
        with pytest.raises(ERR):validate_image_review(d,True)


@pytest.fixture
def image_service(physical_ledger):
    l,args=physical_ledger;s=WorkerFenceService(l);j=args[0]
    h=next(x for x in (1001,1002,1003) if x not in (l.worker_uid,l.agent_uid))
    s.register_project(j.data['project'],h,require_images=True)
    s.synchronize(req(j))
    return s,args,h


def test_image_mode_approval_pin_recovery(image_service):
    s,args,h=image_service;j=args[0];p,t=j.data['project'],j.data['fence']
    with build_images(*args[2:5]) as images:
        with pytest.raises(ProtocolError):s.stage_physical(*args)
        d=s.stage_physical(*args,images=images)
        assert s.stage_physical(*args,images=images)==d
        review=s.review(p,t,h);assert review['physical_review']['image_attestation']['images']['rootfs']['sealed'] is True
        with pytest.raises(ProtocolError):s.pin_approved_images(images,*args)
        with pytest.raises(ProtocolError):s.approve(p,t,d,s.ledger.agent_uid)
        with pytest.raises(ProtocolError):s.approve(p,t,'0'*64,h)
        ack=s.approve(p,t,d,h);s=reopen(s)
        assert s.approve(p,t,d,h)==ack
        with s.pin_approved_images(images,*args) as pins:
            for fd in pins.fds:assert os.pread(fd,8,0)==b'-rom1fs-'
        receipt=s.admit(j)
        assert receipt['physical_review']==prepare_image_review(images,*args).digest.value
        assert receipt['execution_enabled'] is False
        s.synchronize(req(j,t+1))
        with pytest.raises(ProtocolError):s.pin_approved_images(images,*args)
        assert s.inspect(j)==receipt


def test_image_bundle_exchange(image_service):
    s,args,h=image_service;j=args[0];p,t=j.data['project'],j.data['fence']
    with build_images(*args[2:5]) as images,seal_snapshot_files({'wrong':b'x'}) as tree,builder.build_romfs(tree) as wrong:
        d=s.stage_physical(*args,images=images);s.approve(p,t,d,h)
        bad=ImageBundle(wrong,images.rootfs,images.launcher)
        with pytest.raises(IsolationError):s.pin_approved_images(bad,*args)
        images.rootfs.close()
        with pytest.raises(IsolationError):s.pin_approved_images(images,*args)


def test_legacy_project_no_image_mode(physical_ledger):
    l,args=physical_ledger;s=WorkerFenceService(l);j=args[0]
    h=next(x for x in (1001,1002,1003) if x not in (l.worker_uid,l.agent_uid))
    s.register_project(j.data['project'],h);s.synchronize(req(j))
    with build_images(*args[2:5]) as i,pytest.raises(ProtocolError):s.stage_physical(*args,images=i)
    assert s.stage_physical(*args)
    with pytest.raises(sqlite3.IntegrityError):s.register_project(j.data['project'],h,require_images=True)


def test_worker_v3_migration_and_legacy_receipt(physical_ledger):
    l,args=physical_ledger;s=WorkerFenceService(l);j=args[0];p,t=j.data['project'],j.data['fence']
    h=next(x for x in (1001,1002,1003) if x not in (l.worker_uid,l.agent_uid))
    s.register_project(p,h);s.synchronize(req(j));d=s.stage_physical(*args);s.approve(p,t,d,h);old=s.admit(j)
    with l._transaction() as c:
        c.execute('DROP TABLE image_projects');c.execute('PRAGMA user_version=3')
    s=reopen(s)
    with s.ledger._transaction() as c:
        assert c.execute('PRAGMA user_version').fetchone()==(4,)
        assert c.execute('SELECT count(*) FROM image_projects').fetchone()==(0,)
    assert s.inspect(j)==old


def test_persisted_image_binding_removed(image_service):
    s,args,h=image_service;j=args[0];p,t=j.data['project'],j.data['fence']
    with build_images(*args[2:5]) as i:
        d=s.stage_physical(*args,images=i)
        # Simulate corrupt storage, recomputing proposal digest to challenge the mode check.
        from sofia.integration.fence_sync import _proposal_digest, _current_ack
        with s.ledger._transaction() as c:
            data=json.loads(c.execute('SELECT review FROM sync_proposals').fetchone()[0]);del data['image_attestation']
            raw=canonical(data);ack=_current_ack(s.ledger,c,p,t)
            c.execute('UPDATE sync_proposals SET review=?,digest=?',(raw,_proposal_digest(j,raw,ack)))
        with pytest.raises(ProtocolError):s.review(p,t,h)
        with pytest.raises(ProtocolError):s.approve(p,t,d,h)


def test_atomic_image_project_registration(physical_ledger):
    l,args=physical_ledger;s=WorkerFenceService(l);p=args[0].data['project'];h=next(x for x in (1001,1002,1003) if x not in (l.worker_uid,l.agent_uid))
    with l._transaction() as c:c.execute("CREATE TRIGGER reject_image BEFORE INSERT ON image_projects BEGIN SELECT RAISE(ABORT,'test'); END")
    with pytest.raises(sqlite3.IntegrityError):s.register_project(p,h,require_images=True)
    with l._transaction() as c:assert c.execute('SELECT count(*) FROM sync_projects').fetchone()==(0,)


def test_image_quota_and_closed_handles(monkeypatch):
    with fixture_image() as t:
        monkeypatch.setattr(builder,'MAX_IMAGE',512)
        with pytest.raises(IsolationError):builder.build_romfs(t)
    with pytest.raises(IsolationError):builder.build_romfs(t)
    with pytest.raises(IsolationError):builder.build_romfs(object())
    with pytest.raises(IsolationError):builder.SealedImage(0,{})


def test_byte_flips_across_full_image():
    # Deterministic bounded corpus; even a new outer digest cannot legalize hidden bytes.
    with fixture_image() as t,builder.build_romfs(t) as i:
        data=raw_bytes(i,t)
        for pos in range(0,len(data),17):
            changed=bytearray(data);changed[pos]^=0x40;changed=bytes(changed)
            with candidate(changed) as fd,pytest.raises(IsolationError):
                verify_romfs(fd,t,hashlib.sha256(changed).hexdigest())


def test_image_fd_exchange_detected():
    with fixture_image() as t,seal_snapshot_files({'other':b'file'}) as t2:
        with builder.build_romfs(t) as image,builder.build_romfs(t2) as other:
            saved=image._fd
            try:
                image._fd=other._fd
                with pytest.raises(IsolationError):image.verify(t)
            finally:image._fd=saved


def test_pin_cleanup_after_partial_failure(bundle,monkeypatch):
    args,_,_=bundle
    with build_images(*args[2:5]) as i:
        r=prepare_image_review(i,*args);count=len(os.listdir('/proc/self/fd'))
        def fail(*args):raise IsolationError('injected descriptor failure')
        monkeypatch.setattr(i.rootfs,'duplicate_verified',fail)
        with pytest.raises(IsolationError):pin_images(r,i,*args[2:5])
        assert len(os.listdir('/proc/self/fd'))==count


def test_recreated_image_bundle_same_review(bundle):
    args,_,_=bundle
    with build_images(*args[2:5]) as i:r=prepare_image_review(i,*args)
    with build_images(*args[2:5]) as i:
        assert prepare_image_review(i,*args)==r
        with pin_images(r,i,*args[2:5]) as pins:assert len(pins.fds)==3


def test_pin_current_config_binding(image_service):
    from dataclasses import replace
    s,args,h=image_service;j=args[0];p,t=j.data['project'],j.data['fence']
    with build_images(*args[2:5]) as i:
        d=s.stage_physical(*args,images=i);s.approve(p,t,d,h)
        changed=args.copy();changed[-1]=replace(args[-1],cgroup=Path('/sys/fs/cgroup/other'))
        with pytest.raises(ProtocolError):s.pin_approved_images(i,*changed)


def test_image_mode_rejects_legacy_admit(image_service):
    s,args,h=image_service;j=args[0]
    with build_images(*args[2:5]) as i:
        d=s.stage_physical(*args,images=i);s.approve(j.data['project'],j.data['fence'],d,h)
        with pytest.raises(ProtocolError):s.ledger.admit(j)
        assert s.admit(j)['execution_enabled'] is False
