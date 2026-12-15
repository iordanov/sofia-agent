"""Real Linux file operations in disposable temporary directories; never execute tools."""
from contextlib import contextmanager, ExitStack
from dataclasses import replace
import errno
import fcntl
import json
import mmap
import os
from pathlib import Path
import socket
import stat
import pytest
from sofia.domain import Digest
from sofia.adapters.outbound.development.manifest import encode_snapshot
from sofia.infrastructure.linux import sealed_tree as st
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.infrastructure.linux.sandbox import WorkerConfig
from sofia.integration.materialization import (seal_virtual_snapshot, physical_toolchain,
    prepare_review, verify_approved_review)
from sofia.integration.job_contract import JobBinding
from sofia.integration.protocol import ProtocolError


@contextmanager
def fd(path):
    n = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        yield n
    finally:
        os.close(n)


def capture(path, **kw):
    with fd(path) as n:
        return st.capture_tree(n, os.geteuid(), **kw)


def write(path, data=b'file', mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


@pytest.fixture
def staging(tmp_path):
    p = tmp_path / 'staging'
    p.mkdir(mode=0o700)
    yield p
    # pytest's cleanup runs as the same unprivileged user, not root.
    for root, dirs, files in os.walk(p):
        os.chmod(root, 0o700)
        for name in files:
            if not (Path(root)/name).is_symlink():
                os.chmod(Path(root)/name, 0o600)


def test_virtual_sealed_and_export(staging):
    files = {'a/z': b'z', 'a-a': b'a', 'src/main.asm': b'ld a,1\n', 'empty': b''}
    raw = encode_snapshot(files)
    with seal_virtual_snapshot(raw, Digest.of(raw)) as tree, fd(staging) as p:
        assert tree.read('src/main.asm') == files['src/main.asm']
        assert tree.read('empty') == b''
        assert st.export_tree(tree,p,'input') == tree.digest
        assert (staging/'input/src/main.asm').read_bytes() == files['src/main.asm']
        assert stat.S_IMODE((staging/'input/src').stat().st_mode) == 0o555
        assert stat.S_IMODE((staging/'input/src/main.asm').stat().st_mode) == 0o444
        with capture(staging/'input', expected=tree.digest) as recaptured:
            assert recaptured.manifest == tree.manifest
        with pytest.raises(IsolationError): st.export_tree(tree,p,'input')
    with pytest.raises(IsolationError): tree.read('empty')


def test_seals_enforced_by_kernel():
    with st.seal_snapshot_files({'a':b'abc'}) as tree:
        n=tree._fd
        assert fcntl.fcntl(n,fcntl.F_GET_SEALS)&st._SEALS==st._SEALS
        assert not os.fstat(n).st_mode & 0o111
        for mutate in (lambda:os.pwrite(n,b'X',0),lambda:os.ftruncate(n,0),lambda:os.ftruncate(n,10),
                       lambda:fcntl.fcntl(n,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE),
                       lambda:os.fchmod(n,0o700),lambda:mmap.mmap(n,3,access=mmap.ACCESS_WRITE)):
            with pytest.raises(OSError): mutate()
        assert tree.read('a')==b'abc'


def test_sealed_bytes_survive_source_replacement(tmp_path):
    p=tmp_path/'root';p.mkdir();write(p/'file',b'original');(p/'emptydir').mkdir()
    with capture(p) as old:
        (p/'file').unlink();write(p/'file',b'replaced')
        assert old.read('file')==b'original'
        with pytest.raises(IsolationError): capture(p, expected=old.digest)
        with capture(p) as new: assert new.digest!=old.digest


def test_registered_fd_survives_root_rename(tmp_path):
    root=tmp_path/'root';root.mkdir();write(root/'file',b'old')
    with fd(root) as n:
        root.rename(tmp_path/'old');root.mkdir();write(root/'file',b'new')
        with st.capture_tree(n,os.geteuid()) as tree: assert tree.read('file')==b'old'


@pytest.mark.parametrize('kind',['symlink','dirlink','hardlink','fifo','socket','hidden','unsafe_name','worldwrite','groupwrite','setuid','setgid','sticky','xattr'])
def test_unsafe_tree_entry(tmp_path,kind):
    p=tmp_path/'root';p.mkdir();outside=tmp_path/'outside';outside.write_bytes(b'outside')
    file=p/'file';sock=None
    if kind=='symlink': file.symlink_to(outside)
    elif kind=='dirlink': file.symlink_to(tmp_path,target_is_directory=True)
    elif kind=='hardlink': os.link(outside,file)
    elif kind=='fifo': os.mkfifo(file)
    elif kind=='socket': sock=socket.socket(socket.AF_UNIX);sock.bind(str(file))
    elif kind=='hidden': write(p/'.secret')
    elif kind=='unsafe_name': write(p/'bad name')
    else:
        modes={'worldwrite':0o646,'groupwrite':0o664,'setuid':0o4644,'setgid':0o2644,'sticky':0o1644}
        write(file,mode=modes.get(kind,0o644))
        if kind=='xattr': os.setxattr(file,'user.sofia',b'denied')
    try:
        with pytest.raises(IsolationError): capture(p)
    finally:
        if sock: sock.close()


@pytest.mark.parametrize('path',['','../x','a/../x','/abs','a//b','a/.x','a/b c','x'*256,'a/'*32+'z'])
def test_invalid_snapshot_path(path):
    with pytest.raises(IsolationError): st.seal_snapshot_files({path:b'a'})


@pytest.mark.parametrize('files',[{'a':b'1','a/b':b'2'},{'a':'text'},[],{'a':bytearray(b'1')}])
def test_invalid_snapshot_content(files):
    with pytest.raises(IsolationError): st.seal_snapshot_files(files)


@pytest.mark.parametrize('field,value',[('MAX_FILE',2),('MAX_TOTAL',2),('MAX_ENTRIES',1)])
def test_bounds(tmp_path,monkeypatch,field,value):
    p=tmp_path/'root';p.mkdir();write(p/'a',b'abc');write(p/'b',b'd')
    monkeypatch.setattr(st,field,value)
    with pytest.raises(IsolationError): capture(p)
    with pytest.raises(IsolationError): st.seal_snapshot_files({'a':b'abc','b':b'd'})


def test_concurrent_file_change_denied(tmp_path,monkeypatch):
    p=tmp_path/'root';p.mkdir();write(p/'a',b'abc');original=st.os.read;changed=False
    def read(n,size):
        nonlocal changed
        data=original(n,size)
        if data and not changed:
            changed=True;write(p/'a',b'xyz')
        return data
    monkeypatch.setattr(st.os,'read',read)
    with pytest.raises(IsolationError): capture(p)
    assert changed


def test_concurrent_directory_change_denied(tmp_path,monkeypatch):
    p=tmp_path/'root';p.mkdir();write(p/'a');original=st.os.read;changed=False
    def read(n,size):
        nonlocal changed
        data=original(n,size)
        if data and not changed:
            changed=True;write(p/'new')
        return data
    monkeypatch.setattr(st.os,'read',read)
    with pytest.raises(IsolationError): capture(p)
    assert changed


def test_mount_crossing_denied():
    # Existing /proc mount is enough; no mount or namespace manipulation needed.
    with fd('/') as n:
        with pytest.raises(IsolationError): st._open_beneath(n,'proc')


def test_expected_mismatch_and_invalid_root(tmp_path):
    p=tmp_path/'root';p.mkdir()
    with fd(p) as n:
        for owner in (-1,True,os.geteuid()+1):
            with pytest.raises(IsolationError): st.capture_tree(n,owner)
        for expected in ('bad','f'*64,True):
            with pytest.raises(IsolationError): st.capture_tree(n,os.geteuid(),expected=expected)
    with pytest.raises(IsolationError): st.capture_tree(-1,os.geteuid())


def test_no_memfd_fallback(monkeypatch):
    def fail(*a): raise OSError(errno.ENOSYS,'unsupported')
    monkeypatch.setattr(st.os,'memfd_create',fail)
    with pytest.raises(IsolationError): st.seal_snapshot_files({'a':b'a'})


def test_no_openat2_fallback(tmp_path,monkeypatch):
    p=tmp_path/'root';p.mkdir();write(p/'a')
    def fail(*a): raise IsolationError('unsupported')
    monkeypatch.setattr(st,'_open_beneath',fail)
    with pytest.raises(IsolationError): capture(p)


@pytest.mark.parametrize('name',['../x','/abs','a/b','.hidden','',True])
def test_bad_destination(staging,name):
    with st.seal_snapshot_files({'a':b'a'}) as tree,fd(staging) as n:
        with pytest.raises(IsolationError): st.export_tree(tree,n,name)
        assert not list(staging.iterdir())


def test_unsafe_parent(staging):
    staging.chmod(0o755)
    with st.seal_snapshot_files({'a':b'a'}) as tree,fd(staging) as n:
        with pytest.raises(IsolationError): st.export_tree(tree,n,'input')
    assert not list(staging.iterdir())


def test_failed_export_is_private(staging,monkeypatch):
    with st.seal_snapshot_files({'a':b'a'}) as tree,fd(staging) as n:
        def fail(*a,**kw): raise OSError(errno.ENOSPC,'full')
        monkeypatch.setattr(st.os,'fsync',fail)
        with pytest.raises(IsolationError): st.export_tree(tree,n,'input')
        assert stat.S_IMODE((staging/'input').stat().st_mode)==0o700


def test_extra_file_and_empty_dir_change_inventory(tmp_path):
    p=tmp_path/'root';p.mkdir();write(p/'a')
    with capture(p) as before:
        (p/'empty').mkdir()
        with capture(p) as after: assert before.digest!=after.digest
        write(p/'empty/a')
        with pytest.raises(IsolationError): capture(p,expected=before.digest)


def test_invalid_snapshot_digest():
    raw=encode_snapshot({'a':b'a'})
    with pytest.raises(ProtocolError): seal_virtual_snapshot(raw,Digest.of(b'wrong'))
    with pytest.raises(ProtocolError): seal_virtual_snapshot(raw,None)


def test_direct_constructor_denied():
    with pytest.raises(IsolationError): st.SealedTree(0,[],0o555)


@pytest.fixture
def bundle(tmp_path):
    from uuid import UUID
    from time import time
    from sofia.domain import (Action, ActionId, ActionKind, ActorId, ApprovalId,
        ProjectId, TaskId, ProfilePayload, ResourceLimits)
    from sofia.application.security import ProfileRule
    from sofia.integration.job_contract import LIMIT_NAMES, sandbox_manifest
    p=tmp_path/'rootfs';p.mkdir(mode=0o755)
    for name in ('input','work','dev','proc'): (p/name).mkdir(mode=0o755)
    for name,data,mode in [('usr/bin/make',b'INERT make fixture',0o755),('usr/bin/python3',b'INERT python fixture',0o755),('opt/sofia/worker_entry.py',b'# inert fixture',0o644),('usr/lib/libfixture.so',b'INERT library',0o644)]: write(p/name,data,mode)
    # ROMFS needs 0555 after normalization, including implicit parents.
    for directory, _, _ in os.walk(p):
        os.chmod(directory, 0o755)
    h=tmp_path/'launchers';h.mkdir(mode=0o755)
    h.chmod(0o755)
    write(h/'bwrap',b'INERT bwrap fixture',0o755);write(h/'python3',b'INERT host python fixture',0o755)
    raw=encode_snapshot({'src/main.asm':b'ld a,1\n'})
    def uid(cls,i): return cls(UUID(int=i))
    argv=('/usr/bin/make',);profile=ProfileRule.command(ActionKind.BUILD,'reference',argv)
    a=Action(uid(ActionId,1),uid(TaskId,2),uid(ProjectId,3),ActionKind.BUILD,ProfilePayload(profile.profile,profile.digest))
    actor=uid(ActorId,4); approval=uid(ApprovalId,5); limits=ResourceLimits(30,128,100)
    ll=[getattr(limits,k) for k in LIMIT_NAMES]
    proof=Digest.canonical({'actor':str(actor),'project':str(a.project_id),'action':a.digest.value,'policy':1,'approval':str(approval),'limits':ll})
    with ExitStack() as stack:
        snapshot=stack.enter_context(seal_virtual_snapshot(raw,Digest.of(raw)))
        rootfs=stack.enter_context(capture(p));launchers=stack.enter_context(capture(h))
        tc=physical_toolchain(argv,rootfs);sb=sandbox_manifest(limits)
        job=JobBinding.from_wire({'version':1,'epoch':str(UUID(int=999)),'fence':1,'actor':str(actor),'project':str(a.project_id),'task':str(a.task_id),'action':str(a.id),'kind':a.kind.value,'profile':profile.profile,'profile_digest':profile.digest.value,'dependencies':[],'action_digest':a.digest.value,'policy':1,'approval':str(approval),'approval_record':Digest.of(b'fixture').value,'expires':int(time())+120,'authorization':proof.value,'snapshot':Digest.of(raw).value,'revision':0,'toolchain':Digest.of(tc).value,'sandbox':Digest.of(sb).value,'argv':list(argv),'limits':ll})
        config=WorkerConfig(123,124,125,Path('/var/lib/sofia/worker-images/reference'),Path('/var/lib/sofia/worker-inputs/reference'),Path('/sys/fs/cgroup/sofia'),snapshot.digest)
        yield [job,raw,snapshot,rootfs,launchers,tc,sb,config],p,h


def test_exact_review(bundle):
    args,_,_=bundle
    review=prepare_review(*args); data=json.loads(review.raw)
    assert data['job']==args[0].digest.value and data['rootfs_manifest']==args[3].digest
    assert data['execution_enabled'] is False and data['mount_sources_verified_live'] is False and data['fence_verified_live'] is False
    assert data['command'][-1]=='/usr/bin/make' and '--unshare-net' in data['command']
    assert data['cgroup_controls']['memory.max']==str(128*1024*1024)
    assert verify_approved_review(review.digest,*args)==review
    with pytest.raises(ProtocolError): verify_approved_review(Digest.of(b'other'),*args)
    with pytest.raises(ProtocolError): verify_approved_review(None,*args)


@pytest.mark.parametrize('key,value',[('agent_uid',0),('agent_uid',124),('worker_uid',True),('worker_gid',0),('rootfs',Path('/')),('snapshot',Path('/tmp/input')),('cgroup',Path('/sys/fs/cgroup')),('cgroup',Path('/sys/fs/cgroup/../evil')),('bubblewrap',Path('/bin/sh')),('snapshot_sha256','a'*64)])
def test_bad_config(bundle,key,value):
    args,_,_=bundle; args[-1]=replace(args[-1],**{key:value})
    with pytest.raises(ProtocolError): prepare_review(*args)


@pytest.mark.parametrize('key,value',[('worker_uid',126),('worker_gid',126),('rootfs',Path('/var/lib/sofia/worker-images/other')),('snapshot',Path('/var/lib/sofia/worker-inputs/other')),('cgroup',Path('/sys/fs/cgroup/other'))])
def test_config_change_invalidates_review(bundle,key,value):
    args,_,_=bundle;review=prepare_review(*args);args[-1]=replace(args[-1],**{key:value})
    with pytest.raises(ProtocolError): verify_approved_review(review.digest,*args)


def test_replaced_library_denied(bundle):
    args,p,_=bundle;review=prepare_review(*args)
    write(p/'usr/lib/libfixture.so',b'other library')
    assert verify_approved_review(review.digest,*args)==review # previous sealed bytes still exact
    with capture(p) as new:
        args[3]=new
        with pytest.raises(ProtocolError): prepare_review(*args)


def test_replaced_launcher_denied_by_approval(bundle):
    args,_,h=bundle;review=prepare_review(*args);write(h/'bwrap',b'changed',0o755)
    with capture(h) as new:
        args[4]=new
        with pytest.raises(ProtocolError): verify_approved_review(review.digest,*args)


def test_wrong_physical_snapshot(bundle):
    args,_,_=bundle
    with st.seal_snapshot_files({'src/main.asm':b'changed'}) as changed:
        args[2]=changed
        with pytest.raises(ProtocolError): prepare_review(*args)


def test_mountpoint_and_required_tools(bundle):
    args,p,_=bundle
    from sofia.integration.job_contract import toolchain_manifest
    # Re-bind the declarative job to the changed tree; structural checks must still reject it.
    for target,data,mode in [('proc/hidden',b'content',0o644),('usr/bin/python3',b'',0o755),('opt/sofia/worker_entry.py',b'',0o644)]:
        path=p/target;old=path.read_bytes() if path.exists() else None;write(path,data,mode)
        with capture(p) as changed:
            tc=physical_toolchain(tuple(args[0].data['argv']),changed)
            job=JobBinding.from_wire({**args[0].data,'toolchain':Digest.of(tc).value})
            with pytest.raises(ProtocolError): prepare_review(job,args[1],args[2],changed,args[4],tc,args[6],args[7])
        if old is None:path.unlink()
        else:write(path,old,mode)


def test_nonexecutable_and_bad_toolchain(bundle):
    args,p,_=bundle;(p/'usr/bin/make').chmod(0o644)
    with capture(p) as tree:
        with pytest.raises(ProtocolError): physical_toolchain(('/usr/bin/make',),tree)
    for argv in ((),[],('/bin/sh',)):
        with pytest.raises((ProtocolError,IsolationError)): physical_toolchain(argv,args[3])


def test_actual_binary_bytes_and_mode(tmp_path,staging):
    import sys
    binary=Path(sys.executable).resolve().read_bytes()
    root=tmp_path/'rootfs';root.mkdir(mode=0o755)
    write(root/'usr/bin/python3',binary,0o755)
    with capture(root) as tree,fd(staging) as p:
        tc=json.loads(physical_toolchain(('/usr/bin/python3','-m','pytest'),tree))
        assert tc['executable']==Digest.of(binary).value and tc['rootfs']==tree.digest
        st.export_tree(tree,p,'image')
        target=staging/'image/usr/bin/python3'
        assert target.read_bytes()==binary and stat.S_IMODE(target.stat().st_mode)==0o555
        with capture(staging/'image',expected=tree.digest) as again:
            assert again.read('usr/bin/python3')==binary


def test_missing_or_extra_launchers(bundle):
    args,_,h=bundle
    (h/'bwrap').unlink()
    with capture(h) as changed:
        args[4]=changed
        with pytest.raises(ProtocolError): prepare_review(*args)
    write(h/'bwrap',b'fixture',0o755);write(h/'unexpected',b'fixture')
    with capture(h) as changed:
        args[4]=changed
        with pytest.raises(ProtocolError): prepare_review(*args)


def test_wrong_types_and_closed_handles(bundle):
    args,_,_=bundle
    for index in (0,2,3,4,7):
        wrong=args.copy();wrong[index]=None
        with pytest.raises(ProtocolError): prepare_review(*wrong)
    args[3].close()
    with pytest.raises(IsolationError): prepare_review(*args)


def test_root_xattr_denied(tmp_path):
    p=tmp_path/'root';p.mkdir();os.setxattr(p,'user.sofia',b'denied')
    with pytest.raises(IsolationError): capture(p)


def test_read_missing_or_directory():
    with st.seal_snapshot_files({'a/b':b'c'}) as tree:
        for path in ('a','missing','../outside'):
            with pytest.raises(IsolationError): tree.read(path)


def test_wrong_snapshot_format():
    from sofia.application.errors import PersistenceError
    raw=b'{"files":{},"version":2}'
    with pytest.raises(PersistenceError): seal_virtual_snapshot(raw,Digest.of(raw))


@pytest.fixture
def physical_ledger(bundle,tmp_path):
    from sofia.integration.job_ledger import AdmissionLedger
    if os.geteuid()==0: pytest.skip('physical ledger requires nonroot')
    args,_,_=bundle
    agent=123 if os.geteuid()!=123 else 124
    args[-1]=replace(args[-1],agent_uid=agent,worker_uid=os.geteuid(),worker_gid=os.getegid())
    state=tmp_path/'state';state.mkdir(mode=0o700)
    ledger=AdmissionLedger(state,agent,args[0].data['epoch'],initialize=True)
    return ledger,args


def test_durable_physical_review(physical_ledger):
    from sofia.integration.job_ledger import AdmissionLedger
    l,args=physical_ledger;j=args[0];review=prepare_review(*args)
    assert l.provision_physical(j.digest,review.digest,*args)==review
    assert l.admit(j)['execution_enabled'] is False
    l=AdmissionLedger(l.directory,l.agent_uid,l.epoch)
    assert l.verify_physical_current(review.digest,*args)==review
    l.invalidate(j.data['project'],2)
    with pytest.raises(ProtocolError): l.verify_physical_current(review.digest,*args)


def test_legacy_grant_not_physical(physical_ledger):
    l,args=physical_ledger;j=args[0];review=prepare_review(*args)
    l.provision(j,j.digest,args[1],args[5],args[6])
    with pytest.raises(ProtocolError): l.verify_physical_current(review.digest,*args)
    with pytest.raises(ProtocolError): l.provision_physical(j.digest,review.digest,*args)


def test_atomic_physical_approval_and_identity(physical_ledger):
    l,args=physical_ledger;j=args[0];review=prepare_review(*args)
    for a,b in ((Digest.of(b'wrong'),review.digest),(j.digest,Digest.of(b'wrong'))):
        with pytest.raises(ProtocolError): l.provision_physical(a,b,*args)
    wrong=args.copy();wrong[-1]=replace(args[-1],worker_uid=9999)
    with pytest.raises(ProtocolError): l.provision_physical(j.digest,prepare_review(*wrong).digest,*wrong)
    with l._transaction() as c:
        assert c.execute('SELECT count(*) FROM grants').fetchone()==(0,)
        assert c.execute('SELECT count(*) FROM physical_reviews').fetchone()==(0,)
    l.provision_physical(j.digest,review.digest,*args)
    wrong=args.copy();wrong[-1]=replace(args[-1],cgroup=Path('/sys/fs/cgroup/other'))
    with pytest.raises(ProtocolError): l.verify_physical_current(prepare_review(*wrong).digest,*wrong)


def test_physical_record_tamper_and_sql_rollback(physical_ledger):
    import sqlite3
    l,args=physical_ledger;j=args[0];review=prepare_review(*args)
    with l._transaction() as c:
        c.execute("CREATE TRIGGER reject_review BEFORE INSERT ON physical_reviews BEGIN SELECT RAISE(ABORT,'test'); END")
    with pytest.raises(sqlite3.IntegrityError): l.provision_physical(j.digest,review.digest,*args)
    with l._transaction() as c:
        assert c.execute('SELECT count(*) FROM fences').fetchone()==(0,)
        assert c.execute('SELECT count(*) FROM grants').fetchone()==(0,)
        c.execute('DROP TRIGGER reject_review')
    l.provision_physical(j.digest,review.digest,*args)
    with l._transaction() as c: c.execute('UPDATE physical_reviews SET record=?',(b'tampered',))
    with pytest.raises(ProtocolError): l.verify_physical_current(review.digest,*args)


def test_worker_schema_v1_migration_preserves_claim(physical_ledger):
    import sqlite3
    from sofia.integration.job_ledger import AdmissionLedger
    l,args=physical_ledger;j=args[0];review=prepare_review(*args)
    l.provision(j,j.digest,args[1],args[5],args[6]);receipt=l.admit(j)
    # Construct the exact pre-v2 shape with prior grant/claim; migrate on reopen.
    with sqlite3.connect(l.path) as c:
        for name in ('image_projects','sync_receipts','sync_approvals','sync_proposals','sync_acks','sync_projects','physical_reviews'):
            c.execute('DROP TABLE '+name)
        c.execute('PRAGMA user_version=1')
    l=AdmissionLedger(l.directory,l.agent_uid,l.epoch)
    assert l.inspect(j)==receipt
    with l._transaction() as c:
        assert c.execute('PRAGMA user_version').fetchone()==(4,)
        assert c.execute('SELECT count(*) FROM physical_reviews').fetchone()==(0,)
    with pytest.raises(ProtocolError): l.admit(j)
    with pytest.raises(ProtocolError): l.verify_physical_current(review.digest,*args)
