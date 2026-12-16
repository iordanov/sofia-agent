"""D3: prepare inert guest assets. Never execute staged files or change cgroups."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[2]
sys.path[:0] = [str(HERE), str(HERE.parent/'r5'), str(PROJECT/'src')]
import d2_check as d2
import worker as w
import review as r5
from sofia.infrastructure.linux import sandbox
from sofia.integration.vm_elf import review_files
from sofia.integration.vm_initramfs import _entry
from sofia.integration.vm_guest_assets import canonical

TOOLS = {
    'usr/bin/bwrap': '4fefb3287241d7a6a2cabaa77ad6578cea461b57d6ba9d15785e71f42c98aee3',
    'usr/bin/make': '20fa75db3af3633a0f6def041e72483568bdff8fae9f8f15c2b6171e6f5eaeaf',
    'usr/lib64/libcap.so.2': 'cb1207eb11c857a03da4d0cf16636a9bdaa2df68a25e1092b2f5ac5d758cf874',
}
GROUP = '/sys/fs/cgroup/sofia-worker'
ROOT = 'var/lib/sofia/worker-images/r7'
INPUT = 'var/lib/sofia/worker-inputs/r7'
LIMITS = {'memory.max':'268435456', 'memory.swap.max':'0', 'memory.oom.group':'1',
          'cpu.max':'100000 100000', 'pids.max':'16'}


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path, pin=None, cap=32*1024**2, system=False):
    need(path.resolve(strict=True) == path, str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= cap, str(path))
        if system:
            need(s.st_uid == 0 and not s.st_mode & 0o6022, 'owner/mode '+str(path))
        data = f.read(cap+1)
        need(len(data) == s.st_size and os.fstat(fd).st_ctime_ns == s.st_ctime_ns, 'changed')
    need(pin is None or sha(data) == pin, 'SHA256 '+str(path))
    return data


def check_inventory(rows):
    for name,pin in TOOLS.items():
        row = rows['/'+name]
        need(row['uid']==0 and row['mode']=='0o755' and row['sha256']==pin and 'review' not in row,
             'D1 tool inventory '+name)


def tool_files():
    out = {}
    for name, pin in TOOLS.items():
        p = Path('/'+name).resolve(strict=True)
        need(p.parent == Path('/'+name).parent, 'unexpected tool directory')
        out[name] = (0o555, read(p, pin, system=True))
    return out


def delegation():
    c = w.CONFIG
    need((c.agent_uid,c.worker_uid,c.worker_gid) == (65533,65534,65534)
         and (str(c.cgroup),str(c.rootfs),str(c.snapshot)) == (GROUP,'/'+ROOT,'/'+INPUT),
         'identity or path mismatch')
    need(w.BOUNDS == (12,256,100,4096,16,33554432) and
         sandbox._controls(sandbox.Limits(*w.BOUNDS)) == LIMITS, 'limits')
    # A worker in the parent would prevent enabling domain controllers.
    return dict(schema=1, apply=False, guest_only=True, mount='/sys/fs/cgroup',
                filesystem='cgroup2', parent=GROUP, parent_processes=[],
                controllers=['cpu','memory','pids'], enable_at=['/sys/fs/cgroup',GROUP],
                delegate_to=[65534,65534], delegate_nodes=['.','cgroup.procs','cgroup.threads',
                                                         'cgroup.subtree_control'],
                launcher_leaf=GROUP+'/launcher', job_sibling_prefix=GROUP+'/sofia-',
                agent=dict(uid=65533,gid=65533,group='/sys/fs/cgroup/sofia-agent'),
                worker=dict(uid=65534,gid=65534,groups=[],parent_pid=1,capabilities=[]),
                job_controls=LIMITS, require_kill=True, require_empty_after_cleanup=True,
                timeout_s=12, output_bytes=4096, work_bytes=33554432)


def layout(files, extra=()):
    dirs = set(extra)
    for p,(mode,data) in files.items():
        need(mode in (0o444,0o555) and type(data) is bytes, 'file mode or type')
        need(len(p)<=512 and all(re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,254}',x)
                                 for x in p.split('/')), 'path '+p)
        dirs.update(str(x) for x in Path(p).parents if str(x)!='.')
    need(not dirs.intersection(files) and len(dirs)+len(files)<10000,'collision or count')
    return dirs


def tree(files, extra=()):
    rows = [[p,'dir',0o755] for p in layout(files,extra)]
    rows += [[p,'file',m,len(b),sha(b)] for p,(m,b) in files.items()]
    return sha(canonical(sorted(rows)))


def archive(files, extra):
    dirs = layout(files,extra)
    parts = []
    for i,p in enumerate(sorted(set(files)|dirs),1):
        if p in dirs:
            parts.append(_entry(p,stat.S_IFDIR|0o755,b'',i))
        else:
            mode,data = files[p]
            parts.append(_entry(p,stat.S_IFREG|mode,data,i))
    parts.append(_entry('TRAILER!!!',0,b'',len(parts)+1))
    raw = b''.join(parts)
    return raw + bytes(-len(raw)%512)


def assemble(base, tools):
    need(set(tools)==set(TOOLS) and not set(base).intersection(tools), 'tool inventory')
    outer = dict(base)
    inner = dict(base)
    for p in ('usr/bin/bwrap','usr/lib64/libcap.so.2'):
        outer[p] = tools[p]
    inner['usr/bin/make'] = tools['usr/bin/make']
    graphs = {}
    for label,files,tool in [('guest',outer,'bwrap'),('worker',inner,'make')]:
        graphs[label] = review_files(files,executables=('usr/bin/python3','bin/sh','usr/bin/'+tool))
    inner['opt/sofia/worker_entry.py'] = (0o555,read(HERE.parent/'worker_entry.py'))
    mounts = {'input','proc','dev','work','tmp'}
    snapshot = {'Makefile':(0o444,w.MAKEFILE)}
    need(tree(snapshot)==w.TREE, 'snapshot')
    for p in sorted((PROJECT/'src/sofia').rglob('*.py')):
        outer['opt/sofia/'+p.relative_to(PROJECT).as_posix()] = (0o444,p.read_bytes())
    for name in ('guest.py','worker.py','identity.py'):
        outer['opt/sofia/r7/'+name] = (0o444,read(HERE/name))
    for p,(mode,b) in outer.items():
        if p.startswith('opt/sofia/') and p.endswith('.py'):
            compile(b,p,'exec')
    plan = delegation()
    outer['etc/sofia/delegation.json'] = (0o444,canonical(plan))
    for prefix,entries in [(ROOT,inner),(INPUT,snapshot)]:
        outer.update({prefix+'/'+p:v for p,v in entries.items()})
    dirs = {'dev','proc','sys','run','tmp'} | {ROOT+'/'+m for m in mounts}
    return archive(outer,dirs),dict(graphs=graphs,rootfs=tree(inner,mounts),snapshot=w.TREE,
        executable=sha(inner['usr/bin/make'][1]),delegation=plan,files=len(outer))


def build(home):
    d2.audit(home)
    check_inventory(json.loads(read(home/'r7-kernel.bd9kupex/pair.json'))['host_candidates'])
    k = home/'r7-kernel.bd9kupex/A'
    image = read(k/'arch/x86/boot/bzImage',d2.PIN['kernel'])
    config = read(k/'.config',d2.PIN['config'])
    spec = r5.check_lists(read(HERE.parent/'v4-candidate.json'),r5.r4.PLAN)
    with r5.directory(home/'generic-profile-v4-r3.uvxo_nc8/inbox') as fd:
        files,_,_ = r5.review_stage(fd,spec,r5.r4.PLAN)
    raw,meta = assemble(files,tool_files())
    meta.update(kernel=d2.PIN,base_plan=r5.r4.PLAN,tools=TOOLS,cpio_sha256=sha(raw),
                kernel_path='bzImage',config_path='kernel.config',payload='runtime.cpio',
                entry=['/usr/bin/python3','-ISB','/opt/sofia/r7/guest.py'],
                pid1_included=False,boot_authorized=False,vm_started=False,
                live_enabled=False,cpu_abi_verified=False,delegation_applied=False)
    return {'runtime.cpio':raw,'guest.json':canonical(meta)+b'\n','bzImage':image,'kernel.config':config}


def main():
    need(os.getuid()==os.geteuid()!=0 and len(sys.argv)==1,'nonroot, no arguments')
    os.umask(0o077)
    home = Path.home()/'sofia-guest-r3'
    need(home.resolve(strict=True)==home,'guest workspace')
    out = Path(tempfile.mkdtemp(prefix='r7-assets.',dir=home))
    print('D3',out,flush=True)
    for label in ('A','B'):
        folder = out/label
        folder.mkdir()
        items = build(home)
        for name,data in sorted(items.items()):
            with (folder/name).open('xb') as f:
                f.write(data)
            need(read(folder/name,cap=160*1024**2)==data,'readback')
            if label=='B':
                need(read(out/'A'/name,cap=160*1024**2)==data,'A/B mismatch '+name)
            print(label,name,len(data),sha(data))
        del items,data
    with (out/'SHA256SUMS').open('x') as f:
        for p in sorted(out.glob('[AB]/*')):
            f.write(sha(p.read_bytes())+'  '+str(p.relative_to(out))+'\n')
    print('D3 A/B bytegleich. Kein PID 1, keine VM, keine Freigabe.')


if __name__ == '__main__':
    main()
