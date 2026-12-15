"""Read-only inspection tests. No mounts, loop setup, unshare or subprocess launch.

Synthetic kernel observations are explicitly distinguished from actual FD IO.
The real positive loop and mounted-ROMFS cases require a disposable VM.
"""
from contextlib import contextmanager
from dataclasses import replace
import errno
import fcntl
import hashlib
import json
import os
import struct
from types import SimpleNamespace
import pytest
from sofia.infrastructure.linux import mount_inspection as m
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.infrastructure.linux.sealed_tree import seal_snapshot_files, export_tree
from sofia.infrastructure.linux.romfs_image import build_romfs
from sofia.integration import mount_provisioner as p
from sofia.integration.image_contract import build_images, prepare_image_review
from sofia.integration.materialization import PhysicalReview
from sofia.integration.protocol import ProtocolError
from sofia.adapters.outbound.development.manifest import canonical
from test_verified_images import image_service, candidate
from test_sealed_materialization import bundle, physical_ledger, fd, write, staging
from test_fence_synchronization import req

TARGET=p.VM_ROOT+'/snapshot'
D=(7,42)
ROOT=b'1 1 0:27 / / rw - tmpfs tmpfs rw\n'
LINE=f'2 1 7:42 / {TARGET} ro,nosuid,nodev,noexec - romfs /dev/loop42 ro\n'.encode()


def records():
    return m.parse_mountinfo(ROOT+LINE)


def good_loop():
    return m.LoopRecord(1,2,0,0,0,42,0,0,5)


@pytest.mark.parametrize('bad',[b'',b'1 1 0:0 / / rw - tmpfs x rw',b'\n',
    b'1 1 0:0 / / rw tmpfs x rw\n',b'1 1 0:0 / / rw - tmpfs x rw extra\n',
    b'1 1 0 / / rw - tmpfs x rw\n',b'1 1 0:0 / / rw - - x rw\n',
    b'0 1 0:0 / / rw - tmpfs x rw\n',b'1 0 0:0 / / rw - tmpfs x rw\n',
    b'1 x 0:0 / / rw - tmpfs x rw\n',b'1 1 0:0 x / rw - tmpfs x rw\n',
    b'1 1 0:0 / x rw - tmpfs x rw\n',b'1 1 0:0 / /a\\123 rw - tmpfs x rw\n',
    b'1 1 0:0 / /a\0 rw - tmpfs x rw\n',b'1 1 0:0 / / rw,rw - tmpfs x rw\n',
    b'1 1 0:0 / / rw, - tmpfs x rw\n',b'1  1 0:0 / / rw - tmpfs x rw\n',
    b'18446744073709551616 1 0:0 / / rw - tmpfs x rw\n',ROOT+ROOT])
def test_invalid_mountinfo(bad):
    with pytest.raises(IsolationError):m.parse_mountinfo(bad)


def test_mountinfo_escapes_and_limits(monkeypatch):
    r=m.parse_mountinfo(b'4 3 0:1 /a\\040b /x\\011y\\012z\\134k ro - tmpfs a\\040b ro\n')[4]
    assert r.root=='/a b' and r.target=='/x\ty\nz\\k' and r.source=='a b'
    monkeypatch.setattr(m,'MAX_MOUNTS',1)
    with pytest.raises(IsolationError):records()
    monkeypatch.setattr(m,'MAX_MOUNTINFO',1)
    with pytest.raises(IsolationError):m.parse_mountinfo(ROOT)


def test_actual_proc_fdinfo_and_namespace():
    # Genuine read-only kernel observations, not a mount or unshare test.
    before=m._mountinfo()
    with open('/proc/thread-self/ns/mnt','rb') as ns,open('/proc/thread-self/mountinfo','rb') as info:
        ident=m.namespace_id(ns.fileno())
        assert ident[1]>0 and m.mount_id(info.fileno()) in before
        with pytest.raises(IsolationError):m.verify_namespace(ident,ident,before)
        with pytest.raises(OSError):m.namespace_id(info.fileno())
    assert before


def test_private_namespace_policy():
    m.verify_namespace((4,1),(4,2),records())
    with pytest.raises(IsolationError):m.verify_namespace((4,1),(4,1),records())
    with pytest.raises(IsolationError):m.verify_namespace((4,1),(4,2),{})


@pytest.mark.parametrize('tag',['shared:3','master:1','propagate_from:3','unbindable','unknown:1'])
def test_propagation_denied(tag):
    rows=m.parse_mountinfo(ROOT.replace(b' -',b' '+tag.encode()+b' -')+LINE)
    with pytest.raises(IsolationError):m.verify_namespace((4,1),(4,2),rows)


def test_namespace_cycle():
    rows=m.parse_mountinfo(ROOT.replace(b'1 1',b'1 2')+LINE)
    with pytest.raises(IsolationError):m.verify_namespace((4,1),(4,2),rows)


def test_mount_policy_ok():
    assert m.verify_mount_record(records(),2,TARGET,D).mount_id==2


@pytest.mark.parametrize('old,new',[(b'7:42',b'7:43'),(b' / ',b' /sub '),
    (b'romfs',b'ext4'),(b'ro,nosuid,nodev,noexec',b'rw,nosuid,nodev,noexec'),
    (b'ro,nosuid,nodev,noexec',b'ro,nodev,noexec'),(b'ro,nosuid,nodev,noexec',b'ro,nosuid,noexec'),
    (b'ro,nosuid,nodev,noexec',b'ro,nosuid,nodev'),(b'ro,nosuid,nodev,noexec',b'ro,rw,nosuid,nodev,noexec'),
    (b'ro,nosuid,nodev,noexec',b'ro,nosuid,nodev,noexec,exec'),(b' ro\n',b' rw\n'),
    (b' - romfs',b' shared:1 - romfs')])
def test_mount_policy_negative(old,new):
    r=m.parse_mountinfo(ROOT+LINE.replace(old,new))
    with pytest.raises(IsolationError):m.verify_mount_record(r,2,TARGET,D)


@pytest.mark.parametrize('target,dev,parent',[(TARGET,'7:43',1),(TARGET+'/sub','7:43',2),
    ('/other','7:42',1),('/unrelated','7:43',2)])
def test_nested_alias_or_stacked_mount(target,dev,parent):
    r=m.parse_mountinfo(ROOT+LINE+f'3 {parent} {dev} / {target} ro - romfs ignored ro\n'.encode())
    with pytest.raises(IsolationError):m.verify_mount_record(r,2,TARGET,D)


@pytest.mark.parametrize('missing',[os.ST_RDONLY,os.ST_NOSUID,os.ST_NODEV,os.ST_NOEXEC])
def test_vfs_flags(missing):
    all_flags=os.ST_RDONLY|os.ST_NOSUID|os.ST_NODEV|os.ST_NOEXEC
    m.verify_vfs_flags(all_flags)
    with pytest.raises(IsolationError):m.verify_vfs_flags(all_flags & ~missing)


def test_loop_uapi_layout():
    raw=struct.pack('=QQQQQIIII64s64s32sQQ',1,2,0,0,0,42,0,0,5,b'',b'',b'',0,0)
    assert len(raw)==232 and m.decode_loop_status(raw)==good_loop()
    with pytest.raises(IsolationError):m.decode_loop_status(raw[:-1])
    m.verify_loop_record(good_loop(),1,2,1024,1024,1)
    m.verify_loop_record(replace(good_loop(),size_limit=1024),1,2,1024,1024,1)


@pytest.mark.parametrize('field,value',[('backing_dev',9),('backing_inode',9),('backing_rdev',7),
    ('offset',512),('size_limit',512),('encryption',1),('key_size',1),('flags',0),('flags',1),
    ('flags',4),('flags',13),('flags',21)])
def test_loop_status_rejects_mismatch(field,value):
    with pytest.raises(IsolationError):m.verify_loop_record(replace(good_loop(),**{field:value}),1,2,1024,1024,1)


@pytest.mark.parametrize('size,ro',[(512,1),(2048,1),(1024,0)])
def test_loop_size_and_readonly(size,ro):
    with pytest.raises(IsolationError):m.verify_loop_record(good_loop(),1,2,1024,size,ro)


def test_actual_image_and_not_block_device():
    with seal_snapshot_files({'source':b'abc'}) as tree,build_romfs(tree) as image:
        desc=image.verify(tree);n=image.duplicate_verified(tree,desc['sha256'])
        try:
            assert m.verify_image_fd(n,tree,desc['sha256'],desc['bytes'])==desc
            assert m._hash_exact(n,desc['bytes'])==desc['sha256']
            with pytest.raises(IsolationError):m.verify_image_fd(n,tree,'0'*64,desc['bytes'])
            with pytest.raises(IsolationError):m.verify_image_fd(n,tree,desc['sha256'],desc['bytes']+1024)
            with pytest.raises(IsolationError):m.verify_image_fd(image._fd,tree,desc['sha256'],desc['bytes'])
            with pytest.raises(IsolationError):m.verify_loop_fd(n,n,desc['bytes'],desc['sha256'])
            with pytest.raises(IsolationError):m.verify_loop_detached(n,D)
        finally:os.close(n)


def test_short_or_oversized_block_reads(tmp_path):
    f=tmp_path/'short';f.write_bytes(b'123')
    with open(f,'rb') as stream:
        for size in (0,1025,m.MAX_IMAGE+1024,1024):
            with pytest.raises(IsolationError):m._hash_exact(stream.fileno(),size)


def test_actual_full_tree_scan(staging):
    with seal_snapshot_files({'a/b':b'abc','x':b''}) as tree,fd(staging) as stage:
        export_tree(tree,stage,'input')
        with fd(staging/'input') as root:
            assert m.verify_visible_tree(root,tree,owner=os.geteuid())==tree.digest
            with pytest.raises(IsolationError):m.verify_visible_tree(root,tree,owner=os.geteuid()+1)
            (staging/'input').chmod(0o755)
            (staging/'input/x').chmod(0o644)
            (staging/'input/x').write_bytes(b'changed')
            with pytest.raises(IsolationError):m.verify_visible_tree(root,tree,owner=os.geteuid())


@pytest.mark.parametrize('change',['extra','missing','symlink','hardlink','mode','emptydir'])
def test_visible_tree_rejects_incomplete_or_extra(staging,change):
    with seal_snapshot_files({'file':b'x'}) as tree,fd(staging) as stage:
        export_tree(tree,stage,'input');dest=staging/'input';dest.chmod(0o755)
        if change=='extra':write(dest/'extra')
        elif change=='missing':(dest/'file').unlink()
        elif change=='symlink':(dest/'link').symlink_to('file')
        elif change=='hardlink':os.link(dest/'file',dest/'link')
        elif change=='mode':(dest/'file').chmod(0o555)
        else:(dest/'empty').mkdir()
        with fd(dest) as root,pytest.raises(IsolationError):m.verify_visible_tree(root,tree,owner=os.geteuid())


def test_cleanup_records():
    receipt=m.MountReceipt(TARGET,2,D,'a'*64,'b'*64)
    m.verify_cleanup_records(m.parse_mountinfo(ROOT),(receipt,))
    with pytest.raises(IsolationError):m.verify_cleanup_records(records(),(receipt,))
    for line in (LINE.replace(b'2 1',b'3 1'), LINE.replace(TARGET.encode(),b'/other'),
                 LINE.replace(b'7:42',b'7:43').replace(TARGET.encode(),TARGET.encode()+b'/sub')):
        with pytest.raises(IsolationError):m.verify_cleanup_records(m.parse_mountinfo(ROOT+line),(receipt,))


def test_same_namespace_denied_and_fd_cleanup():
    with open('/proc/thread-self/ns/mnt','rb') as ns:
        count=len(os.listdir('/proc/self/fd'))
        with pytest.raises(IsolationError):m.inspect_mounts(ns.fileno(),(None,)*3,(None,)*3,(None,)*3,(None,)*3,(None,)*3)
        assert len(os.listdir('/proc/self/fd'))==count
        assert m.namespace_id(ns.fileno())[1]>0


def test_plan_exact_review(bundle):
    args,_,_=bundle
    with build_images(*args[2:5]) as i:
        review=prepare_image_review(i,*args);plan=p.prepare_mount_plan(review)
        data=plan.data
        assert data['review']==review.digest.value and data['job']==args[0].digest.value
        assert data['format']=='romfs' and data['mount_flags']==['nodev','noexec','nosuid','ro']
        assert data['cleanup_order']==['launcher','rootfs','snapshot']
        assert data['execution_enabled'] is False and data['mount_performed'] is False
        assert [x[0] for x in plan.specifications]==[p.VM_ROOT+'/'+r for r in p.ROLES]
        for role,spec in zip(p.ROLES,plan.specifications):
            assert spec[1]==json.loads(review.raw)['image_attestation']['images'][role]['sha256']
        for raw in (b'{}',b'[]',b' { }',b'{"execution_enabled":true}'):
            with pytest.raises(ProtocolError):p.prepare_mount_plan(PhysicalReview(raw))
        invalid=json.loads(review.raw);invalid['job']='not-a-digest'
        with pytest.raises(ProtocolError):p.prepare_mount_plan(PhysicalReview(canonical(invalid)))


def test_current_approval_before_inspection(image_service,monkeypatch):
    s,args,h=image_service;j=args[0]
    def never(*a):pytest.fail('must not inspect before approval')
    monkeypatch.setattr(p,'inspect_mounts',never)
    with build_images(*args[2:5]) as i:
        s.stage_physical(*args,images=i)
        with pytest.raises(ProtocolError):p.inspect_approved_mounts(s,i,*args,origin_namespace_fd=0,block_fds=(),root_fds=())


@pytest.mark.parametrize('revoked',[False,True])
def test_approved_inspection_integration_mocked_kernel(image_service,monkeypatch,revoked):
    """Real persisted independent approval and sealed images; simulated mount observation."""
    s,args,h=image_service;j=args[0];project,token=j.data['project'],j.data['fence']
    with build_images(*args[2:5]) as i:
        d=s.stage_physical(*args,images=i);s.approve(project,token,d,h)
        seen=[]
        def observation(origin,specs,pins,blocks,roots,trees):
            for n,tree,spec in zip(pins,trees,specs):
                assert m.verify_image_fd(n,tree,spec[1],spec[2])['tree_manifest']==spec[3]
            seen.extend(pins)
            if revoked:s.synchronize(req(j,token+1))
            return (4,2),tuple(m.MountReceipt(t,idx+10,(7,idx),d,manifest) for idx,(t,d,_,manifest) in enumerate(specs))
        monkeypatch.setattr(p,'inspect_mounts',observation)
        if revoked:
            with pytest.raises(ProtocolError):p.inspect_approved_mounts(s,i,*args,origin_namespace_fd=0,block_fds=(),root_fds=())
        else:
            report=p.inspect_approved_mounts(s,i,*args,origin_namespace_fd=0,block_fds=(),root_fds=())
            assert json.loads(report.raw)['status']=='OBSERVED_VM_MOUNTS_ONLY'
            assert json.loads(report.raw)['execution_enabled'] is False
        for n in seen:
            with pytest.raises(OSError):os.fstat(n)


def test_loop_detach_contract_mocked_kernel(monkeypatch):
    """Simulated kernel ioctl result; not evidence of a detached real loop."""
    import stat
    monkeypatch.setattr(m,'_readonly',lambda fd:None)
    # Keep the simulated stat local to the inspector. Python/pytest may call
    # the real os.fstat during exception handling (including Python 3.14).
    class OSProxy:
        def __getattr__(self, name):
            return getattr(os, name)

        def fstat(self, fd):
            assert fd == 123
            return SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=os.makedev(*D))

    monkeypatch.setattr(m, 'os', OSProxy())
    with open(__file__, 'rb') as real_file:
        assert os.fstat(real_file.fileno()).st_size > 0
    def failure(error):
        def fail(fd):raise OSError(error,'simulated')
        return fail
    monkeypatch.setattr(m,'_loop_status',failure(errno.ENXIO));m.verify_loop_detached(123,D)
    with pytest.raises(IsolationError):m.verify_loop_detached(123,(7,43))
    monkeypatch.setattr(m,'_loop_status',failure(errno.EPERM))
    with pytest.raises(IsolationError):m.verify_loop_detached(123,D)
    monkeypatch.setattr(m,'_loop_status',lambda fd:good_loop())
    with pytest.raises(IsolationError):m.verify_loop_detached(123,D)


@pytest.mark.parametrize('bad',['digest','flags','inode','sector','mapping','bytes'])
def test_loop_fd_full_contract_with_simulated_kernel(tmp_path,monkeypatch,bad):
    """Simulated loop ioctl/stat plus actual hash of bytes on a read-only FD."""
    import stat
    f=tmp_path/'block-simulation';f.write_bytes(b'a'*1024)
    with open(f,'rb') as b,seal_snapshot_files({'file':b'x'}) as tree,build_romfs(tree) as image:
        d=image.verify(tree);i=image.duplicate_verified(tree,d['sha256'])
        try:
            # Replace simulated block contents with exactly the image bytes.
            f.write_bytes(os.pread(i,d['bytes'],0) if bad!='bytes' else b'b'*d['bytes'])
            src=os.fstat(i);good=m.LoopRecord(src.st_dev,src.st_ino,0,0,0,42,0,0,5)
            if bad=='flags':good=replace(good,flags=13)
            if bad=='inode':good=replace(good,backing_inode=good.backing_inode+1)
            class OSProxy:
                def __getattr__(self,k):return getattr(os,k)
                def fstat(self,fd):
                    return SimpleNamespace(st_mode=stat.S_IFBLK,st_rdev=os.makedev(*D)) if fd==b.fileno() else os.fstat(fd)
            monkeypatch.setattr(m,'os',OSProxy())
            observed=[]
            def status(fd):
                observed.append(fd)
                return replace(good,number=43) if bad=='mapping' and len(observed)>1 else good
            monkeypatch.setattr(m,'_loop_status',status)
            monkeypatch.setattr(m,'_read_ioctl',lambda fd,op,fmt:{m.BLKGETSIZE64:d['bytes'],m.BLKROGET:1,m.BLKSSZGET:4096 if bad=='sector' else 512}[op])
            # A matching real-byte simulation must work before injecting a wrong digest.
            if bad=='digest':
                device,mapping=m.verify_loop_fd(b.fileno(),i,d['bytes'],d['sha256'])
                assert device==D and mapping==good
            with pytest.raises(IsolationError):m.verify_loop_fd(b.fileno(),i,d['bytes'],'0'*64 if bad=='digest' else d['sha256'])
        finally:os.close(i)


@pytest.mark.parametrize('fault',[None,'mount_table','role2','loop_rebind','duplicate_device','vfs'])
def test_inspector_full_path_simulated_mounts(tmp_path,monkeypatch,fault):
    """Real sealed image verification and real tree scan; fake loop/mount facts."""
    import stat
    from contextlib import ExitStack
    with ExitStack() as stack:
        trees=[];images=[];blocks=[];roots=[];specs=[]
        for idx,role in enumerate(p.ROLES):
            tree=stack.enter_context(seal_snapshot_files({'fixture':role.encode()}));trees.append(tree)
            image=stack.enter_context(build_romfs(tree));d=image.verify(tree)
            n=image.duplicate_verified(tree,d['sha256']);stack.callback(os.close,n);images.append(n)
            b=stack.enter_context(open('/dev/null','rb'));blocks.append(b.fileno())
            path=tmp_path/role
            path.mkdir()
            path.chmod(0o755)
            write(path/'fixture',role.encode())
            r=stack.enter_context(fd(path));roots.append(r)
            specs.append((p.VM_ROOT+'/'+role,d['sha256'],d['bytes'],tree.digest))
        ns=stack.enter_context(open('/proc/thread-self/ns/mnt','rb'))
        rows=m.parse_mountinfo(ROOT+b''.join(f'{10+i} 1 7:{40+i} / {s[0]} ro,nosuid,nodev,noexec - romfs ignored ro\n'.encode() for i,s in enumerate(specs)))
        copied={};orig_dup=m._dup
        def duplicate(st,n):
            new=orig_dup(st,n);copied[new]=n;return new
        monkeypatch.setattr(m,'_dup',duplicate)
        monkeypatch.setattr(m,'namespace_id',lambda n:(4,1) if copied.get(n)==ns.fileno() else (4,2))
        calls=[]
        def tables():
            calls.append(1)
            return {} if fault=='mount_table' and len(calls)>1 else rows
        monkeypatch.setattr(m,'_mountinfo',tables)
        def index(n,group):return group.index(copied[n])
        def loop(b,i,size,digest):
            idx=index(b,blocks)
            if fault=='role2' and idx==1:raise IsolationError('simulated second role error')
            return ((7,40 if fault=='duplicate_device' else 40+idx),good_loop())
        monkeypatch.setattr(m,'verify_loop_fd',loop)
        status_calls=[]
        def loop_status(n):
            status_calls.append(n)
            return replace(good_loop(),offset=512) if fault=='loop_rebind' and len(status_calls)>3 else good_loop()
        monkeypatch.setattr(m,'_loop_status',loop_status)
        monkeypatch.setattr(m,'mount_id',lambda n:10+index(n,roots))
        original_tree_scan=m.verify_visible_tree
        monkeypatch.setattr(m,'verify_visible_tree',lambda n,t,owner:original_tree_scan(n,t,owner=os.geteuid()))
        class OSProxy:
            def __getattr__(self,k):return getattr(os,k)
            def fstat(self,n):
                if copied.get(n) in roots:return SimpleNamespace(st_mode=stat.S_IFDIR,st_dev=os.makedev(7,40+index(n,roots)))
                if copied.get(n) in blocks:return SimpleNamespace(st_mode=stat.S_IFBLK,st_rdev=os.makedev(7,40+index(n,blocks)))
                return os.fstat(n)
            def readlink(self,path):return specs[index(int(path.rsplit('/',1)[1]),roots)][0]
            def fstatvfs(self,n):return SimpleNamespace(f_flag=7 if fault=='vfs' else 15)
        monkeypatch.setattr(m,'os',OSProxy())
        count=len(os.listdir('/proc/self/fd'))
        if fault is None:
            current,receipts=m.inspect_mounts(ns.fileno(),tuple(specs),tuple(images),tuple(blocks),tuple(roots),tuple(trees))
            assert current==(4,2) and len(receipts)==3 and receipts[1].device==(7,41)
        else:
            with pytest.raises(IsolationError):m.inspect_mounts(ns.fileno(),tuple(specs),tuple(images),tuple(blocks),tuple(roots),tuple(trees))
        assert len(os.listdir('/proc/self/fd'))==count
        for n in copied:
            with pytest.raises(OSError):os.fstat(n)
        for n in images+blocks+roots:os.fstat(n)  # borrowed FDs untouched


@pytest.mark.parametrize('field,value',[('version',True),('mount_performed',True),('execution_enabled',True),
    ('namespace','shared'),('format','ext4'),('loop_flags',['read_only']),('logical_sector_bytes',4096),
    ('mount_flags',['ro']),('cleanup_order',['snapshot','rootfs','launcher']),('job','wrong')])
def test_mount_plan_rejects_tampering(bundle,field,value):
    args,_,_=bundle
    with build_images(*args[2:5]) as i:
        d=p.prepare_mount_plan(prepare_image_review(i,*args)).data;d[field]=value
        with pytest.raises(ProtocolError):p.MountPlan(canonical(d))


@pytest.mark.parametrize('field,value',[('target','/etc'),('role','rootfs'),('bytes',1025),('sha256','bad'),('tree_manifest','bad')])
def test_mount_plan_rejects_tampered_role(bundle,field,value):
    args,_,_=bundle
    with build_images(*args[2:5]) as i:
        d=p.prepare_mount_plan(prepare_image_review(i,*args)).data;d['mounts'][0][field]=value
        with pytest.raises(ProtocolError):p.MountPlan(canonical(d))


def test_cleanup_report_and_namespace_binding(bundle,monkeypatch):
    args,_,_=bundle
    with build_images(*args[2:5]) as i:
        plan=p.prepare_mount_plan(prepare_image_review(i,*args))
        receipts=tuple(m.MountReceipt(t,idx+10,(7,idx),d,manifest) for idx,(t,d,_,manifest) in enumerate(plan.specifications))
        with open('/proc/thread-self/ns/mnt','rb') as ns:
            ident=m.namespace_id(ns.fileno());report=p.InspectionReport(plan,ident,receipts)
            with pytest.raises(ProtocolError):p.InspectionReport(plan,ident,(receipts[0],)*3)
            with pytest.raises(ProtocolError):p.InspectionReport(plan,ident,receipts[:2])
            with pytest.raises(ProtocolError):p.InspectionReport(plan,ident,(replace(receipts[0],device=receipts[1].device),*receipts[1:]))
            with pytest.raises(ProtocolError):p.InspectionReport(plan,ident,(replace(receipts[0],image_sha256='0'*64),*receipts[1:]))
            seen=[]
            monkeypatch.setattr(p,'verify_namespace_cleanup',lambda n,r:seen.append(('namespace',n)))
            monkeypatch.setattr(p,'verify_loop_detached',lambda n,d:seen.append(('loop',n,d)))
            result=p.inspect_cleanup(report,ns.fileno(),(100,101,102))
            assert result['loop_detach_observed'] is True and result['execution_enabled'] is False
            assert seen==[('namespace',ns.fileno()),('loop',100,(7,0)),('loop',101,(7,1)),('loop',102,(7,2))]
            with pytest.raises(ProtocolError):p.inspect_cleanup(report,ns.fileno(),(100,))
            with pytest.raises(ProtocolError):p.inspect_cleanup(p.InspectionReport(plan,(4,1),receipts),ns.fileno(),(100,101,102))
