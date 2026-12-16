"""Offline r7 D4. Parse the two pinned newc inputs, never extract or run them."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import assets as a
from assets import need, sha, read, canonical, _entry

PIN={'runtime.cpio':(85023232,'0bf8b9428b77efd7f45bca9d330572964533fda019801e0a0775ffbdbe2f40f6'),
     'guest.json':(64261,'a0e57d9ff6af76c736a2d5de62380fae0a21de363655e66f81874c9fcaf09418'),
     'bzImage':(15131648,a.d2.PIN['kernel']),'kernel.config':(147621,a.d2.PIN['config'])}
ENV=dict(PATH='/usr/bin:/bin',LC_ALL='C',TZ='UTC',SOURCE_DATE_EPOCH='1797235258')
FLAGS=['-std=c11','-O2','-Wall','-Wextra','-Werror','-march=x86-64','-mtune=generic',
       '-fPIE','-pie','-Wl,--build-id=none,-z,now,-z,relro,-z,noexecstack']


def compile_init(tmp):
    (tmp/'init.c').write_bytes(read(HERE/'init.c'))
    subprocess.run(['/usr/bin/gcc',*FLAGS,'init.c','-o','init'],check=True,cwd=tmp,
                   env=dict(ENV,TMPDIR=str(tmp)),timeout=60,stdin=subprocess.DEVNULL)
    data=read(tmp/'init')
    a.r5.init_pair(data,data)
    return data


def parse(raw,final=False):
    pos=0
    files={}
    while pos<len(raw):
        need(raw[pos:pos+6]==b'070701' and pos+110<=len(raw),'newc header')
        head=raw[pos+6:pos+110]
        need(re.fullmatch(b'[0-9a-f]{104}',head),'newc fields')
        h=[int(head[i:i+8],16) for i in range(0,104,8)]
        ino,mode,n,size=h[0],h[1],h[11],h[6]
        need(ino==len(files)+1 and 2<=n<=513,'inode/name')
        path=raw[pos+110:pos+109+n].decode('ascii')
        start=(pos+110+n+3)&~3
        end=(start+size+3)&~3
        need(end<=len(raw) and path not in files,'size/duplicate')
        data=raw[start:start+size]
        if path=='TRAILER!!!':
            need(raw[pos:end]==_entry(path,0,b'',ino) and len(raw)==(end+511)&~511
                 and not any(raw[end:]),'trailer')
            return files,pos
        need(all(re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]*',p) for p in path.split('/')),
             'unsafe path')
        if '/' in path:
            need(files.get(path.rsplit('/',1)[0])==(0o40755,b''),'parent')
        if final and path=='dev/console':
            need(raw[pos:end]==a.r5.console(ino),'console')
        else:
            need((mode in (0o100444,0o100555) or (mode==0o40755 and not size))
                 and raw[pos:end]==_entry(path,mode,data,ino),'metadata')
        files[path]=(mode,data)
        pos=end
    raise ValueError('missing trailer')


def check_config(raw):
    lines=set(raw.decode('ascii').splitlines())
    for k in a.d2.REQ+['DEVTMPFS','MULTIUSER','TTY','X86_64']:
        need('CONFIG_'+k+'=y' in lines,k)
    need('# CONFIG_MODULES is not set' in lines,'modules')


def version_info(text):
    section=provider=None
    needs=[]
    definitions=set()
    for line in text.splitlines():
        if line.startswith('Version '):
            section=line.split()[1]
            provider=None
        if section=='needs' and ' File: ' in line:
            provider=line.split(' File: ',1)[1].split()[0]
        if ' Name: ' in line and ' Flags: ' in line:
            name=line.split(' Name: ',1)[1].split()[0]
            if section=='needs':
                need(provider,'version provider')
                needs.append((provider,name))
            if section=='definition':
                definitions.add(name)
    return needs,definitions


def isa_errors(text):
    # GNU readelf -W may render several comma-separated properties on ONE line.
    # A comma inside an ISA list does not start another property.
    errors=[]
    for line in text.splitlines():
        for match in re.finditer(r'\bISA needed:\s*',line):
            rest=line[match.end():]
            field=re.split(r',\s*(?=[^,:]+:)|;',rest,maxsplit=1)[0].strip()
            if any(item.strip()!='x86-64-baseline' for item in field.split(',')):
                errors.append('ISA needed: '+field)
    return errors


def instruction_hints(data,tmp):
    # Advisory only. Disassembly cannot establish reachability or dispatch.
    sample=tmp/'tool.bin'
    sample.write_bytes(data)
    run=subprocess.run(['/usr/bin/objdump','-d','--no-show-raw-insn',str(sample)],
                       env=ENV,timeout=20,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)
    names=set(re.findall(r'^\s*[0-9a-f]+:\s+([a-z0-9]+)\b',
                         run.stdout.decode('ascii','replace'),re.M))
    return sorted(n for n in names if n.startswith(('vmov','vpx','vxor','vadd','vsub','vp','vzeroupper',
                  'vfm','vcvt','vbroad','vperm','vblend','vshuf','vand','vor','vmax','vmin','pcmpestr',
                  'pcmpistr','pblend','pmovzx','pmovsx','round','crc32','popcnt','lzcnt','movbe',
                  'pdep','pext','shlx','shrx','sarx','mulx','bzhi','andn','bextr','blsr','blsi'))
                  and n not in ('andnpd','andnps','pextrw'))


def details(data,tmp):
    p=tmp/'sample'
    p.write_bytes(data)
    text=subprocess.run(['/usr/bin/readelf','-W','-V','-n',str(p)],env=ENV,check=True,
                        timeout=15,stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout.decode('ascii','replace')
    rejected=isa_errors(text)
    return version_info(text), rejected


def inspect(data,tmp):
    versions, bad=details(data,tmp)
    need(not bad,'CPU baseline exceeded: '+' '.join(bad))
    return versions


def sources():
    for pattern in ('sys-apps/bubblewrap-*','sys-libs/libcap-*','sys-devel/make-*',
                    'dev-build/make-*','sys-apps/make-*'):
        for folder in sorted(Path('/var/db/pkg').glob(pattern)):
            print('Paket',folder.name)
            for name in ('CFLAGS','LDFLAGS'):
                path=folder/name
                if path.is_file():
                    flags=path.read_text(errors='replace').split()
                    print(name,repr([v for v in flags if v.startswith(('-march','-mtune','-mx86','-Wl,-z,x86'))]))
    for tool in ('bubblewrap','make','libcap'):
        found=False
        for path in sorted(Path('/var/cache/distfiles').glob(tool+'-[0-9]*.tar*')):
            if path.is_file() and not path.is_symlink() and path.stat().st_size<64*1024**2:
                found=True
                print('Distfile',path.name,sha(path.read_bytes()))
        if not found:
            print('Kein lokales Standard-Distfile:',tool)


def abi(files,init,tmp):
    # Review every ELF in its own loader namespace; identical payloads share analysis.
    cache={}
    reports={}
    errors=[]
    for role,prefix in [('guest',''),('worker',a.ROOT+'/')]:
        group={p[len(prefix):]:(m&511,b) for p,(m,b) in files.items()
               if p.startswith(prefix) and p[len(prefix):].startswith(('bin/','usr/','lib64/','lib/'))
               and b.startswith(b'\x7fELF')}
        if role=='guest':
            group['usr/bin/d4-init']=(0o555,init)
        required=('usr/bin/python3','bin/sh')+(('usr/bin/bwrap','usr/bin/d4-init') if role=='guest'
                                               else ('usr/bin/make',))
        graph=a.review_files(group,executables=required)
        links={(src,target.rsplit('/',1)[-1]):target for src,kind,target in graph['edges']
               if kind=='DT_NEEDED'}
        table={}
        for path,(_,data) in sorted(group.items()):
            key=sha(data)
            if key not in cache:
                cache[key]=details(data,tmp)
            table[path],bad=cache[key]
            name='/init' if path=='usr/bin/d4-init' else '/'+path
            if bad or path in a.TOOLS or name=='/init':
                print('ISA-STOPP' if bad else 'ISA-NEEDED ohne Befund',role,name,key,flush=True)
            if path in a.TOOLS:
                hints=instruction_hints(data,tmp)
                print('CPU-HINWEIS',role,name,'Treffer',len(hints),','.join(hints[:18]),flush=True)
            for line in bad:
                print('   ',line,flush=True)
                errors.append((role,name))
        count=0
        for path,(deps,_) in table.items():
            for lib,version in deps:
                target=links.get((path,lib))
                if target not in table or version not in table[target][1]:
                    print('ABI-STOPP',role,path,lib,version,flush=True)
                    errors.append((role,path))
                count+=1
        need(count>0 and table['usr/bin/python3'][0],'missing version information')
        reports[role]=dict(elf=len(table),version_requirements=count)
    if errors:
        print('Betroffene Pfade',len(set(errors)),'ELF-Inhalte geprüft',len(cache),flush=True)
        try:
            sources()
        except OSError as exc:
            print('Paketinformationsfehler',exc)
        raise ValueError('CPU/ABI incompatible – kein Initramfs erzeugt')
    return reports


def extend(raw,files,pos,init,meta):
    gate=read(HERE/'gate.py')
    compile(gate,'gate.py','exec')
    pins=canonical(dict(rootfs=meta['rootfs'],executable=meta['executable'],bwrap=a.TOOLS['usr/bin/bwrap']))
    add={'init':(0o100555,init),'opt/sofia/r7/gate.py':(0o100444,gate),
         'etc/sofia/d4.json':(0o100444,pins)}
    need(not (set(add)|{'dev/console'}).intersection(files) and
         not any(p.startswith('run/') for p in files),'reserved entries')
    i=len(files)+1
    parts=[raw[:pos],a.r5.console(i)]
    for name,(mode,data) in sorted(add.items()):
        i+=1
        parts.append(_entry(name,mode,data,i))
    parts.append(_entry('TRAILER!!!',0,b'',i+1))
    result=b''.join(parts)
    return result+bytes(-len(result)%512)


def build(folder):
    src={k:read(folder/k,digest,n) for k,(n,digest) in PIN.items()}
    check_config(src['kernel.config'])
    meta=json.loads(src['guest.json'])
    need(meta['kernel']==a.d2.PIN and meta['cpio_sha256']==PIN['runtime.cpio'][1]
         and meta['delegation']==a.delegation() and meta['boot_authorized'] is False
         and meta['live_enabled'] is False,'D3 manifest')
    raw=src.pop('runtime.cpio')
    files,pos=parse(raw)
    for p in ('proc','dev','sys','run'):
        need(files[p]==(0o40755,b''),p)
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td)
        init=compile_init(tmp)
        report=abi(files,init,tmp)
    image=extend(raw,files,pos,init,meta)
    del raw,files
    parsed,_=parse(image,True)
    need(parsed['init']==(0o100555,init) and 'dev/console' in parsed,'initramfs')
    manifest=dict(profile='r7-d4',cpu_review_pending=True,d3=PIN,init_sha256=sha(init),initramfs_sha256=sha(image),
                  kernel=a.d2.PIN,static_abi=report,worker_locked=True,vm_started=False,
                  boot_authorized=False,cpu_runtime_verified=False,abi_runtime_verified=False)
    return {'initramfs.cpio':image,'d4.json':canonical(manifest)+b'\n',
            'bzImage':src['bzImage'],'kernel.config':src['kernel.config']}


def main():
    need(os.getuid()==os.geteuid()!=0 and len(sys.argv)==1,'normal user')
    os.umask(0o077)
    root=Path.home()/'sofia-guest-r3'
    need(root.resolve(strict=True)==root,'workspace')
    out=Path(tempfile.mkdtemp(prefix='r7-initramfs.',dir=root))
    print('D4',out,flush=True)
    sums=[]
    for label in 'AB':
        dest=out/label
        dest.mkdir()
        try:
            items=build(root/'r7-assets.pmlg6ol6'/label)
        except ValueError as exc:
            sys.exit('STOPP '+label+': '+str(exc))
        print(label,json.loads(items['d4.json'])['static_abi'])
        for name,data in sorted(items.items()):
            with (dest/name).open('xb') as f:
                f.write(data)
            need(read(dest/name,cap=len(data))==data,'readback')
            if label=='B':
                need(read(out/'A'/name,cap=len(data))==data,'A/B mismatch '+name)
            sums.append(f'{sha(data)}  {label}/{name}\n')
            print(label,name,len(data),sha(data))
        del items,data
    (out/'SHA256SUMS').write_text(''.join(sums))
    print('D4 A/B bytegleich. Worker gesperrt. Kein Gaststart.')


if __name__=='__main__':
    main()
