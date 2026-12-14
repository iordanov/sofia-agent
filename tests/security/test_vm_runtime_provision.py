"""Offline provisioning, ELF and manager barrier regression; no VM or mounts."""
import hashlib
import importlib.util
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from types import SimpleNamespace
import pytest
from sofia.integration import vm_elf as elf, vm_manager as mgr, vm_provision_runtime as pr, vm_runtime as rt, vm_cgroup as cg, vm_acceptance as vm
from sofia.integration.protocol import ProtocolError
from sofia.integration.vm_initramfs import overlay, SCRIPTS
from sofia.adapters.outbound.development.manifest import canonical
from sofia.infrastructure.linux import fd_transport
from sofia.infrastructure.linux.filesystem import IsolationError


def elf_bytes(*,kind=3,interp=None,needed=(),soname=None,extra=()):
    """Inert well-formed subset fixture, not executable program code."""
    raw=bytearray(4096);raw[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    strings=bytearray(b'\0');tags=[]
    for tag,n in [(1,n) for n in needed]+([(14,soname)] if soname else []):
        tags.append((tag,len(strings)));strings.extend(n.encode()+b'\0')
    tags += [(5,0x400400),(10,len(strings)),*extra,(0,0)]
    struct.pack_into('<HHIQQQIHHHHHH',raw,16,kind,62,1,0x400100 if interp or kind==2 else 0,64,0,0,64,56,2+bool(interp),0,0,0)
    struct.pack_into('<IIQQQQQQ',raw,64,1,5,0,0x400000,0,len(raw),len(raw),4096)
    struct.pack_into('<IIQQQQQQ',raw,120,2,4,0x300,0x400300,0,len(tags)*16,len(tags)*16,8)
    if interp:
        text=interp.encode()+b'\0';raw[0x200:0x200+len(text)]=text
        struct.pack_into('<IIQQQQQQ',raw,176,3,4,0x200,0x400200,0,len(text),len(text),1)
    for i,(tag,value) in enumerate(tags):struct.pack_into('<qQ',raw,0x300+i*16,tag,value)
    raw[0x400:0x400+len(strings)]=strings
    return bytes(raw)


@pytest.fixture
def files():
    loader='/lib64/ld-linux-x86-64.so.2'
    executable=elf_bytes(interp=loader,needed=('liba.so.1',))
    return {'bin/sh':(0o555,executable),'usr/bin/python3':(0o555,executable),
            loader[1:]:(0o555,elf_bytes(soname='ld-linux-x86-64.so.2')),
            'usr/lib64/liba.so.1':(0o444,elf_bytes(needed=('libb.so.2',),soname='liba.so.1')),
            'usr/lib64/libb.so.2':(0o444,elf_bytes(soname='libb.so.2')),
            'usr/lib/python3.13/os.py':(0o444,b'# fixture'),
            'usr/lib/python3.13/encodings/__init__.py':(0o444,b'# fixture')}


def test_elf_graph(files):
    result=elf.review_base(rt.base_archive(files))
    assert result['static_graph_verified'] and len(result['elf_files'])==5 and len(result['edges'])==5
    assert ['usr/lib64/liba.so.1','DT_NEEDED','usr/lib64/libb.so.2'] in result['edges']
    assert not result['runtime_dependency_closure_verified'] and not result['boot_verified'] and not result['live_enabled']
    assert result==elf.review_base(rt.base_archive(dict(reversed(list(files.items())))))


@pytest.mark.parametrize('which',['magic','class','endian','version','machine','kind','phoff','ehsize','phsize','phnum','filesz','memsz','align','entry','dynamic_address','dynamic_size','dynamic_offset','no_null','null_value','after_null','str_addr','str_size','str_start','str_index','str_nul','interp_nul','interp_path','interp_dup','dynamic_dup','no_load'])
def test_elf_malformed(which):
    raw=bytearray(elf_bytes(interp='/lib64/ld.so',needed=('liba.so',)))
    def p(off,fmt,v):struct.pack_into('<'+fmt,raw,off,v)
    if which=='magic':raw[0]=0
    elif which=='class':raw[4]=1
    elif which=='endian':raw[5]=2
    elif which=='version':p(20,'I',2)
    elif which=='machine':p(18,'H',183)
    elif which=='kind':p(16,'H',1)
    elif which=='phoff':p(32,'Q',4090)
    elif which=='ehsize':p(52,'H',0)
    elif which=='phsize':p(54,'H',55)
    elif which=='phnum':p(56,'H',257)
    elif which=='filesz':p(64+32,'Q',4097)
    elif which=='memsz':p(64+40,'Q',1)
    elif which=='align':p(64+48,'Q',3)
    elif which=='entry':p(24,'Q',1)
    elif which=='dynamic_address':p(120+16,'Q',1)
    elif which=='dynamic_size':p(120+32,'Q',15)
    elif which=='dynamic_offset':p(120+8,'Q',0x310)
    elif which=='no_null':p(0x330,'q',2)
    elif which=='null_value':p(0x338,'Q',1)
    elif which=='after_null':p(0x310,'q',0);p(0x318,'Q',0)
    elif which=='str_addr':p(0x318,'Q',0)
    elif which=='str_size':p(0x328,'Q',0)
    elif which=='str_start':raw[0x400]=88
    elif which=='str_index':p(0x308,'Q',255)
    elif which=='str_nul':raw[0x408]=88
    elif which=='interp_nul':raw[0x200+len('/lib64/ld.so')]=88
    elif which=='interp_path':raw[0x200]=88
    elif which=='interp_dup':p(120,'I',3)
    elif which=='dynamic_dup':p(176,'I',2)
    elif which=='no_load':p(64,'I',0)
    with pytest.raises(ProtocolError):elf.inspect_elf(bytes(raw))


@pytest.mark.parametrize('tag',[15,29,0x6ffffdfc,0x6ffffdfd,0x6ffffefa,0x6ffffefb,0x6ffffefc,0x7ffffffd,0x7fffffff])
def test_loader_injection(tag):
    with pytest.raises(ProtocolError):elf.inspect_elf(elf_bytes(extra=((tag,1),)))


@pytest.mark.parametrize('name',['../liba.so','/lib/a.so','x y','é.so','', 'a\\b.so'])
def test_bad_needed(name):
    with pytest.raises(ProtocolError):elf.inspect_elf(elf_bytes(needed=(name,)))


@pytest.mark.parametrize('damage',['missing','ambiguous','loader','loader_mode','loader_exec','soname','not_elf','not_executable','pie','missing_transitive','bad_other_elf','path','alias'])
def test_graph_denies(files,damage):
    lib='usr/lib64/liba.so.1';loader='lib64/ld-linux-x86-64.so.2'
    if damage=='missing':del files[lib]
    elif damage=='ambiguous':files['lib/liba.so.1']=files[lib]
    elif damage=='loader':del files[loader]
    elif damage=='loader_mode':files[loader]=(0o444,files[loader][1])
    elif damage=='loader_exec':files[loader]=(0o555,elf_bytes(kind=2))
    elif damage=='soname':files[lib]=(0o444,elf_bytes(soname='libwrong.so'))
    elif damage=='not_elf':files[lib]=(0o444,b'not ELF')
    elif damage=='not_executable':files['bin/sh']=(0o444,files['bin/sh'][1])
    elif damage=='pie':files['bin/sh']=(0o555,elf_bytes())
    elif damage=='missing_transitive':del files['usr/lib64/libb.so.2']
    elif damage=='bad_other_elf':files['usr/lib64/python3.13/x.so']=(0o444,b'\x7fELF')
    elif damage=='path':files['../bad']=(0o444,b'x')
    elif damage=='alias':files[lib]=(0o555,elf_bytes(interp='/'+loader))
    with pytest.raises(ProtocolError):elf.review_files(files,executables=('bin/sh','usr/bin/python3'))


def test_real_elf_read_only():
    # Read a real interpreter only as a parser fixture; never execute/copy it to a guest.
    raw=Path(sys.executable).read_bytes()
    try:obj=elf.inspect_elf(raw)
    except ProtocolError:pytest.skip('Local Python ELF outside conservative parser profile')
    assert obj.kind in (2,3)


def kernel_fixture():
    raw=bytearray(8192);raw[0x1f1]=4;raw[0x1fe:0x200]=b'\x55\xaa';raw[0x202:0x206]=b'HdrS';struct.pack_into('<H',raw,0x206,0x20f);raw[0x211]=1;raw[0x236]=1
    return bytes(raw)


@pytest.mark.parametrize('damage',['magic','flag','version','setup','short','different','config','profile'])
def test_kernel_pair_bad(damage):
    cfg=rt.config_fragment().encode();raw=kernel_fixture();b=bytearray(raw);other=cfg
    if damage=='magic':b[0x202]=0
    elif damage=='flag':b[0x1fe]=0
    elif damage=='version':b[0x206]=0
    elif damage=='setup':b[0x1f1]=255
    elif damage=='short':b=b[:100]
    elif damage=='different':b[-1]=1
    elif damage=='config':other=cfg+b'# other\n'
    elif damage=='profile':cfg=other=cfg.replace(b'CONFIG_X86_64=y',b'CONFIG_X86_64=n')
    with pytest.raises(ProtocolError):pr.kernel_pair(cfg,other,raw,bytes(b))


@pytest.fixture
def stage(tmp_path,files):
    p=tmp_path/'stage';p.mkdir(mode=0o700);entries=[]
    for name,(mode,raw) in files.items():
        f=p/name;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(raw);f.chmod(mode)
        entries.append({'path':name,'mode':mode,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()})
    return p,{'version':1,'files':entries,'kernel_source_sha256':'a'*64,'toolchain_sha256':'b'*64,
              'kernel_sha256':hashlib.sha256(kernel_fixture()).hexdigest(),
              'kernel_config_sha256':hashlib.sha256(rt.config_fragment().encode()).hexdigest()}


def test_prepare(stage):
    p,m=stage;fd=os.open(p,os.O_DIRECTORY);cfg=rt.config_fragment().encode();k=kernel_fixture()
    try:
        base,r=pr.prepare_runtime(fd,m,hashlib.sha256(canonical(m)).hexdigest(),cfg,cfg,k,k)
        assert r['kernel']['repeat_bytes_equal'] and not r['kernel']['provenance_verified']
        assert r['elf_review']['static_graph_verified'] and not r['boot_verified'] and rt.verify_base(base)
        with pytest.raises(ProtocolError):pr.prepare_runtime(fd,m,'0'*64,cfg,cfg,k,k)
    finally:os.close(fd)


@pytest.mark.parametrize('damage',['version','toolchain','source','kernel','config_digest','extra'])
def test_manifest_bad(stage,damage):
    p,m=stage
    if damage=='version':m['version']=True
    elif damage=='toolchain':m['toolchain_sha256']='bad'
    elif damage=='source':m['kernel_source_sha256']='bad'
    elif damage=='kernel':m['kernel_sha256']='0'*64
    elif damage=='config_digest':m['kernel_config_sha256']='0'*64
    else:m['extra']=1
    fd=os.open(p,os.O_DIRECTORY);cfg=rt.config_fragment().encode();k=kernel_fixture()
    try:
        with pytest.raises(ProtocolError):pr.prepare_runtime(fd,m,hashlib.sha256(canonical(m)).hexdigest(),cfg,cfg,k,k)
    finally:os.close(fd)


@pytest.fixture
def manager():
    c=vm.contract(b'kernel',b'base',overlay({'src/sofia/__init__.py':b'# test',**{'deployment/gentoo/'+s:b'# test' for s in SCRIPTS}}),'0'*64)
    claim=cg.WatchClaim(c,'1'*32,1000);binding=cg.WatchBinding(c,claim.boot_id,'2'*32,(1,2,3),1000)
    plan=cg.manager_plan(c);p='/'+plan['Slice'];s=p+'/'+plan['unit']
    d={'version':1,'unit':plan['unit'],'slice':plan['Slice'],'contract':c.digest,'boot_id':claim.boot_id,'invocation_id':binding.invocation_id,'state':'activating','main_pid':123,'service_path':s,'slice_path':p,'properties':mgr._expected_properties(c),'slice_limits':plan['slice_limits']}
    parent=cg.GroupObservation(binding.group,True,False,(),cg.MEMORY_MAX,0,cg.PIDS_MAX,(cg.CPU_QUOTA,cg.CPU_PERIOD))
    service=replace(parent,identity=(1,3,3),pids=(123,))
    return claim,binding,d,parent,service


def test_manager_adapter(manager):
    claim,binding,d,parent,service=manager;calls=[]
    def reader(unit,slice_name):calls.append((unit,slice_name));return canonical(d)
    snapshot=mgr.SystemdReadAdapter(reader).observe(claim.contract)
    assert calls==[(d['unit'],d['slice'])]
    r=mgr.barrier(claim,binding,snapshot,parent,service,pid=123,now_ns=1001)
    assert r['status']=='OFFLINE_BARRIER_VERIFIED' and not r['live_enabled'] and not r['execution_enabled']
    with pytest.raises(ProtocolError):mgr.activate()


@pytest.mark.parametrize('key,value',[('version',True),('unit','other.service'),('slice','other.slice'),('contract','a'*64),('boot_id','3'*32),('invocation_id','3'*32),('state','deactivating'),('state','unknown'),('main_pid',0),('main_pid',True),('slice_path','/other'),('service_path','/wrong'),('properties',{}),('slice_limits',{}),('main_pid',124),('boot_id','0'*32)])
def test_manager_snapshot_bad(manager,key,value):
    claim,binding,d,parent,service=manager;d[key]=value
    with pytest.raises(ProtocolError):mgr.barrier(claim,binding,mgr.ManagerSnapshot(canonical(d)),parent,service,pid=123,now_ns=1001)


@pytest.mark.parametrize('key,value',[('MemoryMax',1),('TasksMax',True),('CPUQuota','max'),('Delegate',True),('Restart','always'),('PrivateNetwork',False),('User','root'),('KillMode','process'),('ExecStart','/bin/sh')])
def test_manager_properties_bad(manager,key,value):
    claim,binding,d,parent,service=manager;d['properties'][key]=value
    with pytest.raises(ProtocolError):mgr.check_snapshot(claim.contract,mgr.ManagerSnapshot(canonical(d)))


@pytest.mark.parametrize('which',['parent_id','service_id','device','mount','memory','swap','tasks','cpu','parent_frozen','service_frozen','parent_pids','service_pids','parent_empty','service_empty','deadline','early','pid'])
def test_barrier_bad(manager,which):
    claim,binding,d,parent,service=manager;now=1001;pid=123
    if which=='parent_id':parent=replace(parent,identity=(1,4,3))
    elif which=='service_id':service=replace(service,identity=parent.identity)
    elif which=='device':service=replace(service,identity=(2,3,3))
    elif which=='mount':service=replace(service,identity=(1,3,4))
    elif which=='memory':service=replace(service,memory=None)
    elif which=='swap':service=replace(service,swap=None)
    elif which=='tasks':parent=replace(parent,tasks=None)
    elif which=='cpu':parent=replace(parent,cpu=(None,100000))
    elif which=='parent_frozen':parent=replace(parent,frozen=True)
    elif which=='service_frozen':service=replace(service,frozen=True)
    elif which=='parent_pids':parent=replace(parent,pids=(55,))
    elif which=='service_pids':service=replace(service,pids=(123,124))
    elif which=='parent_empty':parent=replace(parent,populated=False)
    elif which=='service_empty':service=replace(service,populated=False,pids=())
    elif which=='deadline':now=claim.started_ns+claim.contract.data['host_seconds']*10**9
    elif which=='early':now=999
    else:pid=124
    with pytest.raises(ProtocolError):mgr.barrier(claim,binding,mgr.ManagerSnapshot(canonical(d)),parent,service,pid=pid,now_ns=now)


def test_record_barrier(manager,tmp_path):
    claim,binding,d,parent,service=manager;fd=os.open(tmp_path,os.O_DIRECTORY)
    snapshot=mgr.ManagerSnapshot(canonical(d))
    def record(digest):return mgr.record_barrier(fd,claim,binding,snapshot,parent,service,pid=123,now_ns=1001,expected_binding_digest=digest)
    try:
        with pytest.raises(ProtocolError):record('0'*64)
        cg.record_claim(fd,claim);digest=cg.record_binding(fd,claim,binding)
        with pytest.raises(ProtocolError):record('0'*64)
        result=record(digest)
        assert result['status']=='OFFLINE_BARRIER_VERIFIED'
        with pytest.raises(FileExistsError):record(digest)
    finally:os.close(fd)


def test_barrier_exchange_model(manager,monkeypatch):
    claim,binding,d,parent,service=manager
    evidence=mgr.barrier(claim,binding,mgr.ManagerSnapshot(canonical(d)),parent,service,pid=123,now_ns=1001)
    sent=[];sock=object();cred=(1,2,3)
    monkeypatch.setattr(mgr,'transport',SimpleNamespace(authenticate=lambda s,u:cred,send_packet=lambda s,raw,fds,deadline:sent.append(raw),receive_packet=lambda *a:(canonical(mgr._response(mgr.decode(sent[0]),evidence)),())))
    assert mgr.check_peer(sock,42,claim,binding,evidence)['status']=='OFFLINE_BARRIER_ONLY'
    req=sent[0]
    monkeypatch.setattr(mgr.transport,'receive_packet',lambda *a:(req,()))
    assert mgr.answer_peer(sock,42,claim,binding,evidence)['status']=='OFFLINE_BARRIER_ONLY'
    assert sent[-1]==canonical(mgr._response(mgr.decode(req),evidence))
    monkeypatch.setattr(mgr.transport,'receive_packet',lambda *a:(b'{}',()))
    with pytest.raises(ProtocolError):mgr.check_peer(sock,42,claim,binding,evidence)
    with pytest.raises(ProtocolError):mgr.answer_peer(sock,42,claim,binding,evidence)


def test_bad_evidence(manager):
    claim,binding,d,parent,service=manager
    req=mgr._challenge(claim,binding,'f'*32)
    for bad in ({},{'claim':claim.digest,'status':'OFFLINE_BARRIER_VERIFIED','live_enabled':True,'execution_enabled':False}):
        with pytest.raises(ProtocolError):mgr._response(req,bad)


@pytest.mark.skipif(os.geteuid()!=0,reason='Separate two UID offline barrier IPC harness')
def test_real_barrier_peer(manager):
    claim,binding,d,parent,service=manager
    ev=mgr.barrier(claim,binding,mgr.ManagerSnapshot(canonical(d)),parent,service,pid=123,now_ns=1001)
    # Actual distinct unprivileged UIDs connect on a filesystem socket; no service or VM.
    with tempfile.TemporaryDirectory(prefix='sofia-barrier-',dir='/tmp') as tmp:
        p=Path(tmp);os.chown(p,65534,65534);p.chmod(0o711);channel=str(p/'socket')
        common='''import socket,sys,os,time
from sofia.integration import vm_manager as m, vm_cgroup as cg, vm_acceptance as vm
from sofia.integration.protocol import decode
from sofia.infrastructure.linux.fd_transport import prepare_socket
c=vm.VMContract(bytes.fromhex(sys.argv[2]));claim=cg.WatchClaim(c,'1'*32,1000);b=cg.WatchBinding(c,claim.boot_id,'2'*32,(1,2,3),1000);e=decode(bytes.fromhex(sys.argv[3]))
s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);prepare_socket(s)
'''
        server=common+'''s.bind(sys.argv[1]);os.chmod(sys.argv[1],0o666);s.listen(1);print('READY',flush=True);conn,_=s.accept()
with conn:print(m.answer_peer(conn,65533,claim,b,e)['status'])
'''
        client=common+'''s.connect(sys.argv[1]);print(m.check_peer(s,65534,claim,b,e)['status'])
'''
        args=[channel,claim.contract.raw.hex(),canonical(ev).hex()];env=dict(os.environ,PYTHONPATH=str(Path(__file__).resolve().parents[2]/'src'),PYTHONDONTWRITEBYTECODE='1')
        a=subprocess.Popen([sys.executable,'-c',server,*args],user=65534,group=65534,extra_groups=(),env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            import select
            assert select.select([a.stdout],[],[],10)[0] and a.stdout.readline().strip()=='READY'
            b=subprocess.run([sys.executable,'-c',client,*args],user=65533,group=65533,extra_groups=(),env=env,capture_output=True,text=True,timeout=10)
            out,err=a.communicate(timeout=10)
            assert b.returncode==a.returncode==0,(b.stderr,err)
            assert b.stdout.strip()==out.strip()=='OFFLINE_BARRIER_ONLY'
        finally:
            if a.poll() is None:a.kill();a.wait()


def test_manifest_decode(stage):
    _,m=stage;raw=canonical(m)
    assert pr.decode_manifest(raw)==m
    for malformed in (raw+b'\n',b'{"version":1,"version":1}',b'{"version":1.0}',b'[]',b'\xff',b''):
        with pytest.raises(ProtocolError):pr.decode_manifest(malformed)


def script(name):
    p=Path(__file__).resolve().parents[2]/'deployment/gentoo'/name
    spec=importlib.util.spec_from_file_location('r2_test_'+p.stem,p);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod


def test_packaging_cli(stage,tmp_path,capsys):
    mod=script('offline_prepare_vm_runtime.py');p,m=stage
    manifest=tmp_path/'manifest.json';manifest.write_bytes(canonical(m))
    cfg=tmp_path/'config-a';cfg.write_bytes(rt.config_fragment().encode());cfg2=tmp_path/'config-b';cfg2.write_bytes(cfg.read_bytes())
    k=tmp_path/'kernel-a';k.write_bytes(kernel_fixture());k2=tmp_path/'kernel-b';k2.write_bytes(k.read_bytes())
    out=tmp_path/'output';out.mkdir(mode=0o700)
    args=['--stage',str(p),'--manifest',str(manifest),'--manifest-sha256',hashlib.sha256(manifest.read_bytes()).hexdigest(),
          '--config-a',str(cfg),'--config-b',str(cfg2),'--kernel-a',str(k),'--kernel-b',str(k2),'--output',str(out)]
    assert mod.main(args)==0 and 'live_enabled=false' in capsys.readouterr().out
    assert rt.verify_base((out/'base.cpio').read_bytes())
    assert set(f.name for f in out.iterdir())=={'base.cpio','runtime-review.json'}
    with pytest.raises(ProtocolError):mod.main(args)
    link=tmp_path/'symlink';link.symlink_to(cfg)
    with pytest.raises(ProtocolError):mod.read_file(link,4096)


def test_r2_probe_closed(monkeypatch,capsys):
    mod=script('offline_vm_r2_probe.py')
    def fail(*a):raise ProtocolError('fixture missing')
    monkeypatch.setattr(mod,'qemu_review',fail)
    monkeypatch.setattr(mod.vm_systemd_read,'BusReader',lambda:SimpleNamespace(identity=fail))
    assert mod.main(['--qemu-sha256','0'*64,'--check-pid1-bus'])==0
    d=mgr.decode(capsys.readouterr().out.encode());assert not d['manager']['pid1_owner_observed'] and not d['qemu']['candidate_matches_expected_digest']
    for k in ('boot_verified','vm_started','mount_performed','live_enabled','execution_enabled'):assert d[k] is False


def test_r2_qemu_file_read(monkeypatch):
    mod=script('offline_vm_r2_probe.py')
    # Use an independently readable regular reference binary, not a launch.
    for p in (Path('/usr/bin/true'),Path('/usr/bin/env'),Path(sys.executable).resolve()):
        try:st=p.stat()
        except OSError:continue
        if p.is_file() and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o7022 and st.st_mode&0o111:break
    else:pytest.skip('No eligible root-owned reference executable')
    p=p.resolve();raw=p.read_bytes();sha=hashlib.sha256(raw).hexdigest()
    monkeypatch.setattr(mod.vm,'QEMU',str(p))
    r=mod.qemu_review(sha);assert r['candidate_matches_expected_digest'] and not r['independently_approved']
    with pytest.raises(ProtocolError):mod.qemu_review('0'*64)


@pytest.mark.parametrize('which',['normal','active','expired','wrong_digest','wrong_group','service_limits','controller_dead','unit_mismatch'])
def test_review_watchdog(manager,tmp_path,which):
    claim,binding,d,parent,service=manager;fd=os.open(tmp_path,os.O_DIRECTORY)
    try:
        cg.record_claim(fd,claim);digest=cg.record_binding(fd,claim,binding)
        r=mgr.record_barrier(fd,claim,binding,mgr.ManagerSnapshot(canonical(d)),parent,service,pid=123,now_ns=1001,expected_binding_digest=digest)
        expected=hashlib.sha256(canonical(r)).hexdigest();now=1002;alive=True;wanted='MONITOR'
        if which=='active':d['state']='active'
        elif which=='expired':now=claim.started_ns+claim.contract.data['host_seconds']*10**9;wanted='REQUEST_MANAGER_STOP'
        elif which=='wrong_digest':expected='0'*64;wanted='QUARANTINE_REQUIRED'
        elif which=='wrong_group':service=replace(service,identity=(1,44,3));wanted='QUARANTINE_REQUIRED'
        elif which=='service_limits':service=replace(service,memory=None);wanted='REQUEST_MANAGER_STOP'
        elif which=='controller_dead':alive=False;wanted='REQUEST_MANAGER_STOP'
        elif which=='unit_mismatch':d['unit']='bad.service';wanted='QUARANTINE_REQUIRED'
        r=mgr.review_watchdog(fd,claim,binding,mgr.ManagerSnapshot(canonical(d)),parent,service,expected_barrier_digest=expected,now_ns=now,controller_alive=alive,manager_stop_confirmed=False)
        assert r['action']==wanted and not r['vm_destruction_verified'] and not r['live_enabled']
    finally:os.close(fd)


@pytest.mark.parametrize('flag',[0x800,0x1000000])
def test_nondefault_loader_flags(flag):
    with pytest.raises(ProtocolError):elf.inspect_elf(elf_bytes(extra=((0x6ffffffb,flag),)))
