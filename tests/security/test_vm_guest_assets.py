"""No kernel build, VM, mount or execution of staged binaries."""
import copy
import hashlib
import os
from pathlib import Path
import pytest
from sofia.integration import vm_guest_assets as ga, vm_provision_runtime as pr, vm_runtime as rt
from sofia.integration.protocol import ProtocolError
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.adapters.outbound.development.manifest import canonical
from test_vm_runtime_provision import files, kernel_fixture


def digest(raw):return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def staging(tmp_path,files):
    inbox=tmp_path/'inbox';out=tmp_path/'out';inbox.mkdir(0o700);out.mkdir(0o700)
    package=inbox/'runtime';package.mkdir(0o700)
    rows=[]
    for i,(path,(mode,raw)) in enumerate(files.items()):
        source='f'+str(i);p=package/source;p.write_bytes(raw);p.chmod(mode)
        rows.append({'package':'runtime','source':source,'path':path,'mode':mode,'bytes':len(raw),'sha256':digest(raw)})
    cfg=rt.config_fragment().encode();image=kernel_fixture()
    spec={'version':1,'kernel_source_sha256':'a'*64,'toolchain_sha256':'b'*64,'kernel_sha256':digest(image),'kernel_config_sha256':digest(cfg),'packages':{'runtime':'c'*64},'files':rows}
    return inbox,out,spec,cfg,image


def test_kernel_plan():
    p=ga.kernel_build_plan('/home/user/guest-work','/home/user/repo/kernel.config','a'*64,'b'*64,0,2,fragment_sha256='c'*64)
    assert p==ga.kernel_build_plan('/home/user/guest-work','/home/user/repo/kernel.config','a'*64,'b'*64,0,2,fragment_sha256='c'*64)
    assert p['environment']['KBUILD_BUILD_TIMESTAMP']=='1970-01-01 00:00:00 UTC'
    assert p['build_argv'][-2:]==['-j2','bzImage'] and p['configure_argv'][-1][-1]=='olddefconfig'
    assert p['config'].endswith('/build/.config') and p['kernel'].endswith('/build/arch/x86/boot/bzImage')
    assert not any(p[k] for k in ('build_performed','boot_verified','vm_started','live_enabled','execution_enabled'))
    assert 'install' not in str(p['configure_argv'])+str(p['build_argv'])


@pytest.mark.parametrize('workspace,fragment,epoch,jobs',[('/','/home/user/f',0,2),('/usr/src/linux','/home/user/f',0,2),('/home/user/../x','/home/user/f',0,2),('/home/user/work','/home/user/work/f',0,2),('/home/user/x y','/home/user/f',0,2),('/home/user/work','relative',0,2),('/home/user/work','/home/user/f',-1,2),('/home/user/work','/home/user/f',2**32,2),('/home/user/work','/home/user/f',True,2),('/home/user/work','/home/user/f',0,0),('/home/user/work','/home/user/f',0,25)])
def test_bad_plan(workspace,fragment,epoch,jobs):
    with pytest.raises(ProtocolError):ga.kernel_build_plan(workspace,fragment,'a'*64,'b'*64,epoch,jobs,fragment_sha256='c'*64)


def run_stage(inbox,out,spec,expected=None):
    a=os.open(inbox,os.O_DIRECTORY|os.O_RDONLY);b=os.open(out,os.O_DIRECTORY|os.O_RDONLY)
    try:return ga.materialize_stage(a,b,spec,expected or digest(canonical(spec)))
    finally:os.close(a);os.close(b)


def test_roundtrip(staging):
    inbox,out,spec,cfg,img=staging
    (inbox/'runtime'/'unregistered').write_bytes(b'not included')
    report=run_stage(inbox,out,spec)
    raw=(out/'runtime-manifest.json').read_bytes();m=pr.decode_manifest(raw)
    assert report['runtime_manifest_sha256']==digest(raw)
    fd=os.open(out/'stage',os.O_RDONLY|os.O_DIRECTORY)
    try:base,r=pr.prepare_runtime(fd,m,digest(raw),cfg,cfg,img,img)
    finally:os.close(fd)
    assert digest(base)==report['candidate_base_sha256'] and r['elf_review']['static_graph_verified']
    assert not r['boot_verified'] and not report['package_provenance_verified']
    assert len(m['files'])==len(spec['files']) and not (out/'stage'/'unregistered').exists()
    with pytest.raises(ProtocolError):run_stage(inbox,out,spec)


def test_repeat_and_alias(staging,tmp_path):
    inbox,out,spec,_,_=staging
    row=copy.deepcopy(spec['files'][0]);row['path']='usr/bin/sh-alias';spec['files'].append(row)
    report=run_stage(inbox,out,spec)
    second=tmp_path/'second';second.mkdir(0o700)
    assert run_stage(inbox,second,spec)==report
    assert (out/'runtime-manifest.json').read_bytes()==(second/'runtime-manifest.json').read_bytes()
    a=out/'stage/bin/sh';b=out/'stage/usr/bin/sh-alias'
    assert a.read_bytes()==b.read_bytes() and a.stat().st_ino!=b.stat().st_ino
    assert a.stat().st_nlink==b.stat().st_nlink==1


@pytest.mark.parametrize('damage',['version','bool','package','unknown','unused','source_abs','source_escape','source_empty','dest','dup','collision','mode','size','digest','total','extra'])
def test_bad_spec(staging,damage):
    inbox,out,spec,_,_=staging;r=spec['files'][0]
    if damage=='version':spec['version']=2
    elif damage=='bool':spec['version']=True
    elif damage=='package':spec['packages']={'../bad':'a'*64}
    elif damage=='unknown':r['package']='unknown'
    elif damage=='unused':spec['packages']['unused']='a'*64
    elif damage=='source_abs':r['source']='/etc/passwd'
    elif damage=='source_escape':r['source']='../file'
    elif damage=='source_empty':r['source']=''
    elif damage=='dest':r['path']='etc/passwd'
    elif damage=='dup':spec['files'].append(copy.deepcopy(r))
    elif damage=='collision':q=copy.deepcopy(r);q['path']=r['path']+'/child';spec['files'].append(q)
    elif damage=='mode':r['mode']=0o4755
    elif damage=='size':r['bytes']=-1
    elif damage=='digest':r['sha256']='x'*64
    elif damage=='total':r['bytes']=rt.MAX_BASE
    elif damage=='extra':r['extra']=1
    with pytest.raises(ProtocolError):run_stage(inbox,out,spec)
    assert not list(out.iterdir())


@pytest.mark.parametrize('damage',['symlink','hardlink','fifo','mode','nonexec','bytes','hash','missing','rootmode','outmode','digest','elf'])
def test_stage_reject(staging,damage):
    inbox,out,spec,_,_=staging;r=spec['files'][0];p=inbox/r['package']/r['source'];old=p.read_bytes();expected=None
    if damage=='symlink':p.unlink();p.symlink_to('/etc/passwd')
    elif damage=='hardlink':os.link(p,p.with_suffix('.link'))
    elif damage=='fifo':p.unlink();os.mkfifo(p)
    elif damage=='mode':p.chmod(0o777)
    elif damage=='nonexec':p.chmod(0o444)
    elif damage=='bytes':r['bytes']+=1
    elif damage=='hash':r['sha256']='a'*64
    elif damage=='missing':p.unlink()
    elif damage=='rootmode':inbox.chmod(0o755)
    elif damage=='outmode':out.chmod(0o755)
    elif damage=='digest':expected='a'*64
    elif damage=='elf':
        p.chmod(0o755);p.write_bytes(b'not ELF');r['bytes']=7;r['sha256']=digest(b'not ELF')
    with pytest.raises((ProtocolError,IsolationError,OSError)):run_stage(inbox,out,spec,expected)
    assert not list(out.iterdir())


@pytest.mark.parametrize('raw',[b'',b'{}',b'{"version":1,"version":1}',b'\xff',b'[]',b'NaN',b'1.2'])
def test_decode_reject(raw):
    with pytest.raises(ProtocolError):ga.decode_stage_plan(raw)


def test_decode(staging):
    _,_,spec,_,_=staging;raw=canonical(spec)
    assert ga.decode_stage_plan(raw)==spec
    with pytest.raises(ProtocolError):ga.decode_stage_plan(raw+b'\n')


def mapping_of(spec):
    return dict(spec,files=[{k:v for k,v in row.items() if k not in ('bytes','sha256')} for row in spec['files']])


def candidate(inbox,mapping):
    fd=os.open(inbox,os.O_RDONLY|os.O_DIRECTORY)
    try:return ga.candidate_stage_plan(fd,mapping)
    finally:os.close(fd)


def test_candidate(staging):
    inbox,out,spec,_,_=staging;m=mapping_of(spec)
    assert ga.decode_mapping(canonical(m))==m
    result=candidate(inbox,m)
    assert result==dict(spec,files=sorted(spec['files'],key=lambda r:r['path']))
    assert result==candidate(inbox,dict(m,files=list(reversed(m['files']))))
    assert run_stage(inbox,out,result)['static_graph_verified']


@pytest.mark.parametrize('bad',['digest_in_mapping','size_in_mapping','unknown_package','duplicate','path','noncanonical','wrong_type','empty'])
def test_candidate_mapping_bad(staging,bad):
    _,_,spec,_,_=staging;m=mapping_of(spec);r=m['files'][0]
    if bad=='digest_in_mapping':r['sha256']='a'*64
    elif bad=='size_in_mapping':r['bytes']=1
    elif bad=='unknown_package':r['package']='unknown'
    elif bad=='duplicate':m['files'].append(dict(r))
    elif bad=='path':r['source']='../host'
    elif bad=='wrong_type':m['files']={}
    elif bad=='empty':m['files']=[]
    raw=canonical(m)+(b'\n' if bad=='noncanonical' else b'')
    with pytest.raises(ProtocolError):ga.decode_mapping(raw)


def test_candidate_does_not_authorize_change(staging):
    inbox,out,spec,_,_=staging;m=mapping_of(spec);plan=candidate(inbox,m);row=plan['files'][0]
    path=inbox/row['package']/row['source'];path.chmod(0o755);path.write_bytes(b'changed')
    with pytest.raises((ProtocolError,IsolationError)):run_stage(inbox,out,plan)
    assert not list(out.iterdir())


def test_fragment_digest_required():
    with pytest.raises(ProtocolError):ga.kernel_build_plan('/home/user/guest-work','/home/user/repo/kernel.config','a'*64,'b'*64,0,2,fragment_sha256='wrong')


def test_candidate_limit(staging,monkeypatch):
    inbox,_,spec,_,_=staging
    monkeypatch.setattr(ga,'MAX_BASE',4095)
    with pytest.raises(ProtocolError):candidate(inbox,mapping_of(spec))


def test_stage_cli(staging,tmp_path):
    import subprocess
    import sys
    if os.geteuid()==0:pytest.skip('Offline CLI requires nonroot')
    inbox,out,spec,_,_=staging
    repo=Path(__file__).resolve().parents[2]
    cmd=[sys.executable,str(repo/'deployment/gentoo/offline_guest_assets.py')]
    env=dict(os.environ,PYTHONPATH=str(repo/'src'),PYTHONDONTWRITEBYTECODE='1')
    mapping=tmp_path/'mapping.json';mapping.write_bytes(canonical(mapping_of(spec)))
    raw=subprocess.check_output(cmd+['inventory','--inbox',str(inbox),'--mapping',str(mapping)],env=env)
    plan=tmp_path/'plan.json';plan.write_bytes(raw)
    assert ga.decode_stage_plan(raw)['files']
    r=subprocess.run(cmd+['stage','--inbox',str(inbox),'--plan',str(plan),'--output',str(out),'--plan-sha256',digest(raw)],env=env,check=True,capture_output=True)
    assert b'"execution_enabled":false' in r.stdout and (out/'stage-review.json').is_file()


def test_kernel_plan_cli(tmp_path):
    import subprocess
    import sys
    if os.geteuid()==0:pytest.skip('Offline CLI requires nonroot')
    repo=Path(__file__).resolve().parents[2]
    fragment=tmp_path/'fragment.config';raw=rt.config_fragment().encode();fragment.write_bytes(raw)
    cmd=[sys.executable,str(repo/'deployment/gentoo/offline_guest_assets.py'),'kernel-plan','--workspace',str(tmp_path/'work'),'--fragment',str(fragment),'--source-sha256','a'*64,'--toolchain-sha256','b'*64,'--epoch','0','--fragment-sha256']
    env=dict(os.environ,PYTHONPATH=str(repo/'src'),PYTHONDONTWRITEBYTECODE='1')
    r=subprocess.run(cmd+[digest(raw)],env=env,capture_output=True,check=True)
    assert b'"build_performed":false' in r.stdout and not (tmp_path/'work').exists()
    r=subprocess.run(cmd+['c'*64],env=env,capture_output=True)
    assert r.returncode!=0 and not r.stdout
