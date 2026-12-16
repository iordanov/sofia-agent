"""Offline r7 D4.3. Build from pinned distfiles; never launch a guest."""
import io
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import d4_build as d
from d4_build import a, read, sha, need, canonical

SOURCES={
 'libcap-2.78.tar.xz':'0d621e562fd932ccf67b9660fb018e468a683d7b827541df27813228c996bb11',
 'bubblewrap-0.13.0.tar.xz':'4734237473c0e5d695e4e9034a34e43b2dbf5164655bd13fa59ae376b2b7a765',
 'make-4.4.1.tar.lz':'8814ba072182b605d156d7589c19a43b89fc58ea479b9355146160946f8cf6e9'}
OLD={'initramfs.cpio':'70ccb4bb113af938a361580cd0e00c6a0fb3e00c93385f31a597fc8f22de3296',
     'd4.json':'747595e7acca79a5bb27feb05e61155fd536a3c64ab70443918dd351ab44a5d2',
     'kernel.config':a.d2.PIN['config'],'bzImage':a.d2.PIN['kernel']}
CAP='usr/lib64/libcap.so.2'
BW='usr/bin/bwrap'
MK='usr/bin/make'
DEST={CAP:CAP,BW:BW,MK:a.ROOT+'/'+MK}
FLAGS='-O2 -g0 -march=x86-64 -mtune=generic -fno-lto'
LINK='-Wl,--build-id=none,-z,now,-z,relro,-z,noexecstack'
MAX=128*1024**2


def lzip(data):
    # lzip member header, raw LZMA1 and 20-byte little endian trailer.
    out=bytearray()
    while data:
        need(len(data)>26 and data[:5]==b'LZIP\x01','lzip header')
        size=1 << (data[5]&31)
        size-=size//16*(data[5]>>5)
        need(4096<=size<=64*1024**2,'lzip dictionary')
        dec=lzma.LZMADecompressor(format=lzma.FORMAT_RAW,filters=[
            dict(id=lzma.FILTER_LZMA1,dict_size=size,lc=3,lp=0,pb=2)])
        piece=dec.decompress(data[6:],max_length=MAX-len(out)+1)
        tail=dec.unused_data
        need(dec.eof and len(tail)>=20 and len(out)+len(piece)<=MAX,'lzip payload')
        need(int.from_bytes(tail[:4],'little')==zlib.crc32(piece) and
             int.from_bytes(tail[4:12],'little')==len(piece) and
             int.from_bytes(tail[12:20],'little')==len(data)-len(tail)+20,'lzip checksum')
        out.extend(piece)
        data=tail[20:]
    need(out,'empty lzip')
    return bytes(out)


def unpack(name,data,folder):
    need(sha(data)==SOURCES[name],'source hash '+name)
    top=name.split('.tar.')[0]
    if name.endswith('.lz'):
        data=lzip(data)
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:*') as archive:
        members=archive.getmembers()
        need(0<len(members)<30000 and sum(m.size for m in members)<MAX,'archive bound')
        for m in members:
            parts=Path(m.name).parts
            need(parts and parts[0]==top and '..' not in parts,'source path')
        archive.extractall(folder,filter='data')
    return folder/top


def meson_options(src):
    text=next((p.read_text() for p in (src/'meson.options',src/'meson_options.txt') if p.is_file()),'')
    args=[]
    for name in ('man','manpages','docs','tests','selinux','bash_completion','zsh_completion'):
        match=re.search(r"""option\s*\(\s*['"]"""+name+r"""['"]\s*,[^)]*?type\s*:\s*['"](feature|boolean)['"]""",text)
        if match:
            args.append('-D'+name+'='+('disabled' if match[1]=='feature' else 'false'))
    return args


def inputs():
    return {name:read(Path('/var/cache/distfiles')/name,pin,64*1024**2)
            for name,pin in SOURCES.items()}


def build_tools(work,archives,log):
    src={n.split('-')[0]:unpack(n,b,work) for n,b in archives.items()}
    for name in ('home','tmp','pc'):
        (work/name).mkdir()
    cc=work/'generic-cc'
    cc.write_text('#!/bin/sh\nexec /usr/bin/gcc "$@" -march=x86-64 -mtune=generic -fno-lto -g0 '
                  '"-ffile-prefix-map='+str(work)+'=/build" "-fdebug-prefix-map='+str(work)+'=/build"\n')
    cc.chmod(0o700)
    env=dict(d.ENV,HOME=str(work/'home'),TMPDIR=str(work/'tmp'),CC=str(cc),
             CFLAGS=FLAGS,LDFLAGS=LINK,CONFIG_SITE='/dev/null',PYTHONDONTWRITEBYTECODE='1',
             CCACHE_DISABLE='1',MAKEFLAGS='',LANG='C')
    def run(folder,*cmd):
        with log.open('ab') as f:
            f.write(('\n'+str(folder)+' '+' '.join(cmd)+'\n').encode())
            f.flush()
            subprocess.run(cmd,cwd=folder,env=env,stdout=f,stderr=subprocess.STDOUT,
                           stdin=subprocess.DEVNULL,check=True,timeout=900)
    print('libcap 2.78',flush=True)
    lib=src['libcap']/'libcap'
    run(lib,'/usr/bin/make','-j2','CC='+str(cc),'BUILD_CC='+str(cc),'GOLANG=no',
        'PAM_CAP=no','RAISE_SETFCAP=no','lib=lib64','prefix=/usr')
    cap=lib/'libcap.so.2.78'
    need(cap.is_file() and not cap.is_symlink(),'libcap output')
    if not (lib/'libcap.so').exists():
        (lib/'libcap.so').symlink_to(cap.name)
    print('bubblewrap 0.13.0',flush=True)
    # No -L project path in pkg-config: avoid a temporary runpath in the ELF.
    (work/'pc/libcap.pc').write_text('Name: libcap\nDescription: private generic libcap\n'
        'Version: 2.78\nLibs: -lcap\nCflags: -I'+str(lib/'include')+'\n')
    env.update(PKG_CONFIG_PATH=str(work/'pc'),LIBRARY_PATH=str(lib),CPATH=str(lib/'include'))
    bw=src['bubblewrap']
    run(bw,'/usr/bin/meson','setup','out','--prefix=/usr','--wrap-mode=nodownload',
        '--buildtype=plain','-Db_lto=false',*meson_options(bw))
    run(bw,'/usr/bin/meson','compile','-C','out','-j','2')
    candidates=[p for p in (bw/'out').rglob('bwrap') if p.is_file() and not p.is_symlink()]
    need(len(candidates)==1,'bubblewrap output')
    for key in ('PKG_CONFIG_PATH','LIBRARY_PATH','CPATH'):
        env.pop(key)
    print('GNU Make 4.4.1',flush=True)
    mk=src['make']
    run(mk,'/bin/sh','./configure','--prefix=/usr','--without-guile','--disable-nls',
        '--disable-dependency-tracking','--disable-rpath')
    run(mk,'/usr/bin/make','-j2')
    tools={CAP:read(cap),BW:read(candidates[0]),MK:read(mk/'make')}
    for k,b in tools.items():
        need(str(work).encode() not in b,'temporary path '+k)
    return tools


def tool_check(tools,tmp):
    need(set(tools)==set(DEST),'tool set')
    findings=[]
    for path,b in sorted(tools.items()):
        obj=a.r5.inspect_elf(b)
        if path==CAP:
            need(obj.soname=='libcap.so.2' and obj.kind==3,'libcap SONAME')
        else:
            need(obj.interpreter=='/lib64/ld-linux-x86-64.so.2','interpreter '+path)
        if path==BW:
            need('libcap.so.2' in obj.needed,'missing libcap dependency')
        need(sha(b)!=a.TOOLS[path],'unchanged host tool '+path)
        d.inspect(b,tmp)
        hints=d.instruction_hints(b,tmp)
        print(path,sha(b),'CPU-HINWEIS',len(hints),','.join(hints),flush=True)
        if hints:
            findings.append(path)
    need(not findings,'CPU review required '+str(findings))


def worker_digest(files):
    prefix=a.ROOT+'/'
    rows=[]
    for p,(m,b) in files.items():
        if p.startswith(prefix):
            rel=p[len(prefix):]
            rows.append([rel,'dir',m&511] if m==0o40755 else [rel,'file',m&511,len(b),sha(b)])
    return sha(canonical(sorted(rows)))


def replace_tools(files,tools):
    keys='etc/sofia/d4.json'
    old=json.loads(files[keys][1])
    need(old==dict(rootfs=worker_digest(files),executable=a.TOOLS[MK],bwrap=a.TOOLS[BW]),'old bindings')
    new=files.copy()
    for name,path in DEST.items():
        mode,data=files[path]
        need(mode==0o100555 and sha(data)==a.TOOLS[name],'old tool '+path)
        new[path]=(mode,tools[name])
    pins=dict(rootfs=worker_digest(new),executable=sha(tools[MK]),bwrap=sha(tools[BW]))
    new[keys]=(0o100444,canonical(pins))
    return new,pins


def pack(files):
    parts=[]
    for i,(p,(m,b)) in enumerate(files.items(),1):
        parts.append(a.r5.console(i) if p=='dev/console' else d._entry(p,m,b,i))
    raw=b''.join(parts)+d._entry('TRAILER!!!',0,b'',len(parts)+1)
    return raw+bytes(-len(raw)%512)


def stage(folder,tools,tmp):
    src={p:read(folder/p,h,MAX) for p,h in OLD.items()}
    d.check_config(src['kernel.config'])
    meta=json.loads(src['d4.json'])
    need(meta['worker_locked'] is True and meta['boot_authorized'] is False
         and meta['initramfs_sha256']==OLD['initramfs.cpio'],'D4.2 binding')
    files,_=d.parse(src.pop('initramfs.cpio'),True)
    need(sha(files['init'][1])==meta['init_sha256'] and
         files['opt/sofia/r7/gate.py'][1]==read(HERE/'gate.py'),'locked init/gate')
    files,pins=replace_tools(files,tools)
    report=d.abi(files,files['init'][1],tmp)
    image=pack(files)
    need(d.parse(image,True)[0]==files,'newc readback')
    manifest=dict(profile='r7-d4.3',sources=SOURCES,prior=OLD,flags=FLAGS,tools={k:sha(v) for k,v in tools.items()},
                  kernel=a.d2.PIN,init_sha256=meta['init_sha256'],initramfs_sha256=sha(image),
                  static_abi=report,bindings=pins,worker_locked=True,boot_authorized=False,
                  vm_started=False,cpu_runtime_verified=False,abi_runtime_verified=False)
    return {'kernel.config':src['kernel.config'],'bzImage':src['bzImage'],
            'initramfs.cpio':image,'d43.json':canonical(manifest)+b'\n',
            **{Path(k).name:v for k,v in tools.items()}}


def main():
    need(os.getuid()==os.geteuid()!=0 and len(sys.argv)==1,'nonroot')
    os.umask(0o077)
    home=Path.home()/'sofia-guest-r3'
    need(home.resolve(strict=True)==home and re.fullmatch(r'[/a-zA-Z0-9_.-]+',str(home)),'workspace')
    out=Path(tempfile.mkdtemp(prefix='r7-generic.',dir=home))
    print('D43',out,flush=True)
    for program in ('gcc','make','meson','pkg-config','readelf','objdump'):
        need(os.access('/usr/bin/'+program,os.X_OK),'missing '+program)
    need(shutil.disk_usage(home).free>1024**3,'free space')
    archives=inputs()
    sums=[]
    for label in 'AB':
        work=out/('build-'+label)
        work.mkdir()
        dest=out/label
        dest.mkdir()
        log=out/(label+'.log')
        print('Build',label,log,flush=True)
        try:
            tools=build_tools(work,archives,log)
        except (subprocess.SubprocessError,ValueError,OSError):
            if log.exists():
                print('\n'.join(log.read_text(errors='replace').splitlines()[-35:]),flush=True)
            raise
        tool_check(tools,work/'tmp')
        items=stage(home/'r7-initramfs.pq9mxwxp'/label,tools,work/'tmp')
        for name,data in sorted(items.items()):
            with (dest/name).open('xb') as f:
                f.write(data)
            need(read(dest/name,cap=MAX)==data,'readback')
            if label=='B':
                need(read(out/'A'/name,cap=MAX)==data,'A/B mismatch '+name)
            sums.append(f'{sha(data)}  {label}/{name}\n')
            print(label,name,len(data),sha(data),flush=True)
        del items,data
    (out/'SHA256SUMS').write_text(''.join(sums))
    print('D4.3 A/B bytegleich. Keine VM, Worker gesperrt.')


if __name__=='__main__':
    main()
