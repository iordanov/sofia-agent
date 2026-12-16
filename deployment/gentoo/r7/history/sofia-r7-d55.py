"""Sofia r7 D5.5. Only --boot-once can request one isolated diagnostic."""
import os,sys,stat,hashlib,fcntl,json,subprocess,tempfile,errno
from pathlib import Path
from contextlib import contextmanager
import socket,struct,secrets,re,time,contextlib
BASE=Path.home()/'sofia-guest-r3'
MARKER=BASE/'r7-d55-mlq1ehlt.attempt'
PLAN_HASH='3e8aa2be64fe83d0136e19213e91c9153686207fe7f4d24161eaa45dc9690bc1'
TRACE='e2cb16cc2a0e407ea0ee61b42ebbac77843d759999dae79fc69352146eac8b27'
def require(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
@contextmanager
def sealed(name,data):
    fd=os.memfd_create(name,os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING|getattr(os,'MFD_NOEXEC_SEAL',8))
    try:
        require(os.write(fd,data)==len(data),'short write')
        mask=fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,mask)
        seals=fcntl.fcntl(fd,fcntl.F_GET_SEALS)
        require(seals & (mask|32)==mask|32 and not os.fstat(fd).st_mode&0o111,'seal')
        require(os.pread(fd,len(data)+1,0)==data,'readback')
        try:os.pwrite(fd,b'X',0)
        except OSError as e:require(e.errno==errno.EPERM,'unexpected errno')
        else:raise ValueError('write possible')
        os.lseek(fd,0,0)
        os.fchmod(fd,0o444)
        yield fd
    finally:os.close(fd)
def verdict(data):
    if not data or len(data)>262144 or not data.endswith(b'\n'): return False
    if any(w in data.lower() for w in (b'kernel panic',b'invalid opcode',b'segfault',b'traceback',
           b'kernel bug',b'oops:',b'power_off failed',b'sofia-r7-trial',b'sofia-r7 ')):return False
    records=[x for x in data.replace(b'\r\n',b'\n').split(b'\n') if b'R7 ' in x or b'D52 ' in x or b'D54 ' in x]
    return records==[b'R7 CPU 0 178bfbfd 80002001 00000000 2193fbfd 00000007',
                     b'R7 CPU 1 178bfbfd 80002001 00000000 2193fbfd 00000007',
                     b'D54 ROOT 0755 OK',b'D52 STEP 1',b'D52 STEP 2',b'D52 STEP 3',
                     b'R7 D4 PREFLIGHT LOCKED',b'R7 D4 END 0']

PEER=r"""
def verdict(data):
    if not data or len(data)>262144 or not data.endswith(b'\n'): return False
    if any(w in data.lower() for w in (b'kernel panic',b'invalid opcode',b'segfault',b'traceback',
           b'kernel bug',b'oops:',b'power_off failed',b'sofia-r7-trial',b'sofia-r7 ')):return False
    records=[x for x in data.replace(b'\r\n',b'\n').split(b'\n') if b'R7 ' in x or b'D52 ' in x or b'D54 ' in x]
    return records==[b'R7 CPU 0 178bfbfd 80002001 00000000 2193fbfd 00000007',
                     b'R7 CPU 1 178bfbfd 80002001 00000000 2193fbfd 00000007',
                     b'D54 ROOT 0755 OK',b'D52 STEP 1',b'D52 STEP 2',b'D52 STEP 3',
                     b'R7 D4 PREFLIGHT LOCKED',b'R7 D4 END 0']
import os,sys,stat,hashlib,fcntl,socket,struct,json,time,subprocess
from pathlib import Path
path,owner,origin,uid,unit,parent,main,opts,parameters,limit=sys.argv[1:]
fixed=json.loads(opts)
deadline=float(limit)
def clock():return time.clock_gettime(time.CLOCK_BOOTTIME)
def check(ok,key):
    if not ok: raise SystemExit('STOPP '+key)
check(os.getuid()==os.getgid()==int(uid) and set(os.getgroups())<={int(uid)},'uid')
s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
s.settimeout(12)
s.connect(path)
pid,user,group=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
check((pid,user)==(int(origin),int(owner)),'sender')
binary=open('/usr/bin/qemu-system-x86_64','rb')
check(hashlib.file_digest(binary,'sha256').hexdigest()=='2fc86693f11ce17dc0a63f9373c318ae81e80bcc0c9d10b88a26d76db5b4cb8c','qemu')
check(hashlib.sha256(opts.encode()).hexdigest()=='4330227961904c5155243b42a9d45cf48c64b6290575b3ec96020a07489f7ba9','options')
check(parameters=='console=ttyS0,115200 rdinit=/init -- sofia-r7-d4','cmdline')
msg,fds,flags,_=socket.recv_fds(s,65,2)
check(len(msg)==32 and not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC) and len(fds)==2,'packet')
proof=[]
for fd,size,expected in zip(fds,(15131648,85110272),(
 'bbbb99e8b37df00ae5eb8c065af72b807cfce62873a72c778d56229cdff63e5d',
 'e2cb16cc2a0e407ea0ee61b42ebbac77843d759999dae79fc69352146eac8b27'),strict=True):
    st=os.fstat(fd)
    check(stat.S_ISREG(st.st_mode) and not st.st_nlink and st.st_size==size and stat.S_IMODE(st.st_mode)==0o444,'inode')
    check(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY and fcntl.fcntl(fd,fcntl.F_GET_SEALS)==47,'seals')
    with open('/proc/self/fd/'+str(fd),'rb') as f:
        check(os.path.samestat(st,os.fstat(f.fileno())) and hashlib.file_digest(f,'sha256').hexdigest()==expected,'digest')
    proof.append([st.st_dev,st.st_ino,size,expected])
reply=dict(nonce=msg.hex(),proof=proof,inv=os.environ['INVOCATION_ID'])
import select,tempfile,secrets
def get(conn):
    raw,anc,flags,_=conn.recvmsg(4096,128)
    check(raw and not anc and not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC),'control packet')
    return raw
def send(conn,value):
    conn.sendall(json.dumps(value,sort_keys=True,separators=(',',':')).encode())
def who(conn):
    return struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
def manager(name):
    x=subprocess.check_output(['/usr/bin/systemctl','--system','show',name,'--property=ActiveState,ControlGroup,InvocationID,MainPID,User,Group,PrivateNetwork,NoNewPrivileges,Delegate,Restart,KillMode,BindsTo,After'],timeout=3,text=True)
    return dict(line.split('=',1) for line in x.splitlines())
def events(fd):
    def read(name):
        x=os.open(name,os.O_NOFOLLOW|os.O_RDONLY,dir_fd=fd)
        try:return os.read(x,8192).decode().strip()
        finally:os.close(x)
    for k,v in [('cpu.max','200000 100000'),('pids.max','128'),('memory.max','2147483648'),('memory.swap.max','0')]:
        check(read(k)==v,k)
    e=dict(line.split() for line in read('cgroup.events').splitlines())
    check(e['frozen']=='0','frozen')
    return e['populated'],read('cgroup.procs')
def ident(fd):
    st=os.fstat(fd)
    return [st.st_dev,st.st_ino]
def proof_check():
    for fd,old in zip(fds,proof,strict=True):
        check(ident(fd)==old[:2] and fcntl.fcntl(fd,fcntl.F_GET_SEALS)==47,'proof changed')
if uid=='986':
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='sofia-barrier-') as tmp:
        endpoint=tmp+'/peer'
        listener=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        listener.settimeout(10)
        listener.bind(endpoint)
        listener.listen(1)
        os.chmod(endpoint,0o666)
        os.chmod(tmp,0o711)
        send(s,dict(reply,endpoint=endpoint))
        link=listener.accept()[0]
        link.settimeout(8)
        pid,user,group=who(link)
        check(user==group==987 and pid>1,'vm credentials')
        pidfd=os.pidfd_open(pid)
        poll=select.poll()
        poll.register(pidfd,select.POLLIN)
        p=Path('/sys/fs/cgroup')/parent
        check(parent not in Path('/proc/self/cgroup').read_text(),'observer location')
        flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY
        pf=os.open(p,flags)
        cf=os.open(main,flags,dir_fd=pf)
        a=manager(parent)
        b=manager(main)
        check(a['ActiveState']=='active' and a['ControlGroup']=='/'+parent,'parent')
        check(all(b.get(k)==v for k,v in dict(MainPID=str(pid),User='sofia-vm',Group='sofia-vm',ControlGroup='/'+parent+'/'+main,ActiveState='active',PrivateNetwork='yes',NoNewPrivileges='yes',Delegate='no',Restart='no',KillMode='control-group').items()),'launcher')
        check(unit in b['BindsTo'].split() and unit in b['After'].split(),'dependency')
        nonce=secrets.token_hex(32)
        send(link,dict(challenge=nonce,inv=reply['inv']))
        answer=json.loads(get(link))
        check(answer==dict(challenge=nonce,proof=proof,inv=b['InvocationID']),'peer mismatch')
        proof_check()
        check(not poll.poll(0) and events(pf)==('1','') and events(cf)==('1',str(pid)),'membership')
        check([x.name for x in p.iterdir() if x.is_dir()]==[main],'exclusive')
        check(a==manager(parent) and b==manager(main),'manager changed')
        send(s,dict(pid=pid,vm=b['InvocationID'],parent=a['InvocationID'],groups=[ident(pf),ident(cf)],nonce=nonce))
        check(get(s)==b'ONE_DIAGNOSTIC','barrier')
        check(not poll.poll(0) and events(cf)==('1',str(pid)) and manager(main)==b,'changed')
        check(clock()<deadline-100,'late')
        link.sendall(b'ONE_DIAGNOSTIC')
        startmsg=json.loads(get(link))
        child=startmsg['pid']
        check(type(child)==int and child>1 and child!=pid,'child')
        childfd=os.pidfd_open(child)
        childpoll=select.poll()
        childpoll.register(childfd,select.POLLIN)
        def running():
            check(clock()<deadline-16 and not poll.poll(0) and not childpoll.poll(0),'deadline/exit')
            check(events(pf)==('1','') and events(cf)[0]=='1' and set(events(cf)[1].split())=={str(pid),str(child)},'live group')
        running()
        send(s,dict(child=child,started=True))
        buf=bytearray()
        while True:
            check(clock()<deadline-12 and not poll.poll(0),'supervisor deadline')
            ready=select.select([link,s],[],[],.2)[0]
            check(s not in ready,'controller disconnected')
            if link not in ready:
                if not childpoll.poll(0):
                    pop,procs=events(cf)
                    check(pop=='1' and set(procs.split()) in ({str(pid),str(child)},{str(pid)}),'unexpected member')
                continue
            packet=get(link)
            if packet[:1]!=b'D':break
            check(len(buf)+len(packet)-1<=262144,'serial cap')
            buf.extend(packet[1:])
            s.sendall(packet)
        check(a==manager(parent) and b==manager(main),'manager changed')
        rc=json.loads(packet)['returncode']
        check(childpoll.poll(2000) and type(rc)==int,'reap')
        os.close(childfd)
        check(events(cf)==('1',str(pid)),'child remains')
        send(s,dict(returncode=rc,serial=hashlib.sha256(buf).hexdigest(),diagnostic=verdict(bytes(buf))))
        link.sendall(b'CLOSE_ONLY')
        check(poll.poll(6000),'pidfd exit timeout')
        until=time.monotonic()+4
        while events(pf)!=('0',''):
            check(time.monotonic()<until,'parent populated')
            time.sleep(.05)
        check(os.path.samestat(p.stat(),os.fstat(pf)) and a==manager(parent),'parent changed')
        for fd in (cf,pf,pidfd):os.close(fd)
        link.close()
        listener.close()
    s.sendall(b'EMPTY')
else:
    send(s,reply)
    route=json.loads(get(s))
    link=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    link.settimeout(10)
    link.connect(route['endpoint'])
    check(who(link)==(route['pid'],986,986),'supervisor credentials')
    challenge=json.loads(get(link))
    check(challenge['inv']==route['inv'] and len(challenge['challenge'])==64,'challenge')
    proof_check()
    send(link,dict(challenge=challenge['challenge'],proof=proof,inv=reply['inv']))
    check(get(link)==b'ONE_DIAGNOSTIC' and clock()<deadline-100,'not authorized')
    proof_check()
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='sofia-empty-') as cwd:
        check(not os.listdir(cwd),'cwd')
        argv=['/usr/bin/qemu-system-x86_64',*fixed,'-kernel','/proc/self/fd/'+str(fds[0]),'-initrd','/proc/self/fd/'+str(fds[1]),'-append',parameters]
        proc=subprocess.Popen(argv,executable='/proc/self/fd/'+str(binary.fileno()),cwd=cwd,
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            env={'PATH':'/usr/bin:/bin','LANG':'C','HOME':'/nonexistent','XDG_CONFIG_HOME':'/nonexistent'},
            close_fds=True,pass_fds=(*fds,binary.fileno()),start_new_session=True,umask=0o077)
        try:
            send(link,dict(pid=proc.pid))
            total=0
            pipes=[proc.stdout,proc.stderr]
            while pipes or proc.poll() is None:
                check(clock()<deadline-14,'guest did not power off before deadline')
                ready=select.select([link,s,*pipes],[],[],.1)[0]
                check(s not in ready and link not in ready,'supervisor lost')
                for stream in pipes[:]:
                    if stream not in ready:continue
                    chunk=os.read(stream.fileno(),3000)
                    if not chunk:
                        pipes.remove(stream)
                        continue
                    total+=len(chunk)
                    check(total<=262144,'output limit')
                    if stream is proc.stdout:link.sendall(b'D'+chunk)
                    else:print(repr(chunk),file=sys.stderr,flush=True)
            rc=proc.wait(timeout=1)
            send(link,dict(returncode=rc))
            check(get(link)==b'CLOSE_ONLY','ack')
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
            proc.stdout.close()
            proc.stderr.close()
    link.close()
for fd in fds:os.close(fd)
s.close()
"""
def save(path,data):
    with path.open('xb') as f:
        f.write(json.dumps(data,sort_keys=True).encode()+b'\n')
        f.flush()
        os.fsync(f.fileno())
    d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(d)
    finally:os.close(d)
    return sha(path.read_bytes())

def handoff(a,b,out,plan):
    token=secrets.token_hex(16)
    parent='sofia_vm_'+token+'.slice'
    main='sofia-vm-'+token+'.service'
    observer='sofia-observe-'+token+'.service'
    print(parent,main,observer,flush=True)
    env=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C')
    def run(*cmd):
        return subprocess.check_output(cmd,env=env,timeout=12,text=True)
    def sudo(*cmd):return run('/usr/bin/sudo','-n',*cmd)
    def show(unit):
        r=run('/usr/bin/systemctl','--system','show',unit,'--property=ActiveState,InvocationID,MainPID,ControlGroup,User,Group,PrivateNetwork,NoNewPrivileges,Delegate,KillMode,Restart')
        return dict(x.split('=',1) for x in r.splitlines())
    require(sys.stdin.isatty() and sys.stdout.isatty(),'Terminal erforderlich')
    print('Einmaliger QEMU-Diagnoseboot, TCG qemu64, 2 CPUs, 1 GiB, keine Gastnetze oder Hostfreigaben.')
    subprocess.run(['/usr/bin/sudo','-v'],check=True)
    p=Path('/sys/fs/cgroup')/parent
    require(not p.exists(),'slice exists')
    start=time.clock_gettime(time.CLOCK_BOOTTIME)
    claim=save(out/'claim.json',dict(plan=plan,boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),token=token,start=start))
    save(MARKER,dict(claim=claim,report=str(out)))
    children={}
    evidence={}
    try:
        sudo('/usr/bin/busctl','--system','call','org.freedesktop.systemd1','/org/freedesktop/systemd1','org.freedesktop.systemd1.Manager','StartTransientUnit','ssa(sv)a(sa(sv))',parent,'fail','6','StopWhenUnneeded','b','false','MemoryMax','t','2147483648','MemorySwapMax','t','0','TasksMax','t','128','CPUQuotaPerSecUSec','t','2000000','CPUQuotaPeriodUSec','t','100000','0')
        initial=show(parent)
        require(initial['ActiveState']=='active' and initial['ControlGroup']=='/'+parent,'slice')
        with contextlib.ExitStack() as stack:
            folder=stack.enter_context(tempfile.TemporaryDirectory(dir='/tmp',prefix='sofia-d55-'))
            path=folder+'/assets'
            sock=stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET))
            sock.bind(path)
            sock.listen(2)
            sock.settimeout(8)
            os.chmod(path,0o666)
            os.chmod(folder,0o711)
            peers=[]
            for unit,user,uid in [(observer,'sofia-supervisor',986),(main,'sofia-vm',987)]:
                cmd=['/usr/bin/sudo','-n','/usr/bin/systemd-run','--quiet','--expand-environment=no','--wait','--collect','--service-type=exec','--unit='+unit,'--uid='+user,'--gid='+user]
                if uid==987:cmd+=['--slice='+parent,'-p','BindsTo='+observer,'-p','After='+observer]
                for prop in 'PrivateNetwork=yes NoNewPrivileges=yes ProtectControlGroups=yes KillMode=control-group Delegate=no Restart=no ProtectHome=yes ProtectSystem=strict ReadWritePaths=/tmp PrivateDevices=yes LimitCORE=0 RuntimeMaxSec=180s TimeoutStartSec=10s TimeoutStopSec=5s MemoryMax=2147483648 MemorySwapMax=0 TasksMax=128 CPUQuota=200% CPUQuotaPeriodSec=100ms OOMPolicy=kill'.split():
                    cmd+=['-p',prop]
                cmd+=['/usr/bin/python3.14','-I','-S','-B','-c',PEER,path,str(os.getuid()),str(os.getpid()),str(uid),unit,parent,main,json.dumps(plan['options'],separators=(',',':')),plan['kernel_parameters'],str(start+180)]
                log=stack.enter_context((out/(user+'.log')).open('xb+'))
                children[unit]=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=log,env=env)
                try:con=stack.enter_context(sock.accept()[0])
                except TimeoutError:
                    print(user,os.pread(log.fileno(),1500,0),flush=True)
                    raise
                con.settimeout(8)
                pid,who,gid=struct.unpack('3i',con.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                require(who==gid==uid and pid>1,'peer')
                info=show(unit)
                expected='/'+parent+'/'+main if uid==987 else '/system.slice/'+observer
                require(all(info.get(k)==v for k,v in dict(MainPID=str(pid),User=user,Group=user,ControlGroup=expected,ActiveState='active',PrivateNetwork='yes',NoNewPrivileges='yes',Delegate='no',Restart='no',KillMode='control-group').items()),info)
                require(re.fullmatch('[a-f0-9]{32}',info['InvocationID']),'invocation')
                nonce=secrets.token_bytes(32)
                with contextlib.ExitStack() as tmp:
                    fds=[tmp.enter_context(open('/proc/self/fd/'+str(x),'rb')) for x in (a,b)]
                    expected_proof=[]
                    for f in fds:
                        st=os.fstat(f.fileno())
                        expected_proof.append([st.st_dev,st.st_ino,st.st_size,hashlib.file_digest(f,'sha256').hexdigest()])
                        f.seek(0)
                    require(socket.send_fds(con,[nonce],[f.fileno() for f in fds])==32,'transfer')
                reply=json.loads(con.recv(2048))
                require(reply['nonce']==nonce.hex() and reply['inv']==info['InvocationID'] and reply['proof']==expected_proof,'receipt')
                if uid==986:
                    endpoint=reply['endpoint']
                    require(re.fullmatch('/tmp/sofia-barrier-[a-zA-Z0-9_-]+/peer',endpoint),'endpoint')
                else:
                    route=dict(pid=int(evidence[observer]['MainPID']),inv=evidence[observer]['InvocationID'],endpoint=endpoint)
                    con.sendall(json.dumps(route).encode())
                peers.append(con)
                evidence[unit]=info
                print(user,'2/2 FDs, Inodes, SHA256 und Seals OK',flush=True)
            require(initial==show(parent),'parent')
            att=json.loads(peers[0].recv(2048))
            require(att['pid']==int(evidence[main]['MainPID']) and att['vm']==evidence[main]['InvocationID'] and att['parent']==initial['InvocationID'],'binding')
            require(att['groups']==[[st.st_dev,st.st_ino] for st in (p.stat(),(p/main).stat())],'groups')
            require(all(show(u)==evidence[u] for u in (main,observer)) and time.clock_gettime(time.CLOCK_BOOTTIME)-start<20,'late/change')
            binding=save(out/'binding.json',dict(claim=claim,attestation=att,services=evidence))
            print('Host-Barriere OK, Bindung',binding,flush=True)
            require(time.clock_gettime(time.CLOCK_BOOTTIME)<start+30,'late binding')
            peers[0].settimeout(12)
            peers[0].sendall(b'ONE_DIAGNOSTIC')
            started=json.loads(peers[0].recv(4096))
            require(started['started'] is True,'no process')
            print('Diagnoseprozess gestartet, PID',started['child'],flush=True)
            serial=bytearray()
            with (out/'serial.bin').open('xb',buffering=0) as capture:
                while True:
                    left=start+180-time.clock_gettime(time.CLOCK_BOOTTIME)
                    require(left>0,'host deadline')
                    peers[0].settimeout(left)
                    packet=peers[0].recv(4096)
                    require(packet,'Supervisor beendet, siehe Logs')
                    if packet[:1]!=b'D':break
                    require(len(serial)+len(packet)-1<=262144,'output limit')
                    capture.write(packet[1:])
                    serial.extend(packet[1:])
                os.fsync(capture.fileno())
            summary=json.loads(packet)
            require(summary['serial']==sha(serial) and summary['diagnostic'] is verdict(bytes(serial)),'serial disagreement')
            peers[0].settimeout(10)
            require(children[main].wait(timeout=8)==0,'launcher exit')
            require(peers[0].recv(64)==b'EMPTY' and children[observer].wait(timeout=8)==0,'supervisor')
            require(initial==show(parent) and 'populated 0' in (p/'cgroup.events').read_text().splitlines(),'cleanup')
    finally:
        if sys.exc_info()[0]:
            for name in (main,observer):
                if name in children:
                    with contextlib.suppress(Exception):sudo('/usr/bin/systemctl','stop',name)
            raw=out/'serial.bin'
            if raw.is_file():print('Serielles Ende',repr(raw.read_bytes()[-1200:]),file=sys.stderr)
            for path in out.glob('*.log'):
                with path.open('rb') as f:
                    data=f.read(1600)
                if data:print(path.name,repr(data),file=sys.stderr)
        for unit,proc in reversed(list(children.items())):
            if proc.poll() is None:
                try:sudo('/usr/bin/systemctl','stop',unit)
                except subprocess.SubprocessError:pass
                with contextlib.suppress(subprocess.TimeoutExpired):proc.wait(timeout=5)
        sudo('/usr/bin/systemctl','stop',parent)
    require(not p.exists(),'remaining slice')
    require(time.clock_gettime(time.CLOCK_BOOTTIME)-start<=180,'cleanup late')
    print('Parent leer und entfernt, beide Testdienste beendet')
    return dict(observed=summary,started=started,binding=binding,claim=claim,services=evidence,parent_empty=True,slice_removed=True,pidfd_exit=True,elapsed_seconds=time.clock_gettime(time.CLOCK_BOOTTIME)-start)

def pinned(path,digest,cap):
    require(path.resolve(strict=True)==path,'indirekter Pfad '+path.name)
    fd=os.open(path,os.O_NOFOLLOW|os.O_CLOEXEC|os.O_RDONLY|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        state=os.fstat(fd)
        require(stat.S_ISREG(state.st_mode) and state.st_uid==os.getuid() and state.st_nlink==1
                and not state.st_mode&0o022 and 0<state.st_size<=cap,'Dateityp '+path.name)
        raw=f.read(cap+1)
        require(len(raw)==state.st_size and sha(raw)==digest,'Hash '+path.name)
        return raw


def preflight():
    raw=pinned(BASE/'r7-plan.5dae0ako/plan.json',PLAN_HASH,65536)
    plan=json.loads(raw)
    require(plan['worker_locked'] is True and not any(plan[k] for k in
            ('network','host_shares','boot_authorized','vm_started','live_acceptance')),'Plan')
    require(plan['host_timeout_seconds']==180 and plan['kernel_parameters']==
            'console=ttyS0,115200 rdinit=/init -- sofia-r7-d4','Bootprofil')
    qemu=Path('/usr/bin/qemu-system-x86_64')
    with qemu.open('rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o7022
                and st.st_mode&0o111 and hashlib.file_digest(f,'sha256').hexdigest()==plan['qemu'],'QEMU')
    folder=BASE/'r7-generic.hor7m_u0'
    keep={}
    for name,pin in plan['files'].items():
        data=pinned(folder/'A'/name,pin,96*1024**2)
        require(data==pinned(folder/'B'/name,pin,96*1024**2),'A/B '+name)
        if name in ('bzImage','initramfs.cpio'):keep[name]=data
    require(len(keep['bzImage'])==15131648 and len(keep['initramfs.cpio'])==85104128,'Größe')
    trace=BASE/'r7-rootfix.mlq1ehlt'
    image=pinned(trace/'A.cpio',TRACE,85110272)
    require(len(image)==85110272 and image==pinned(trace/'B.cpio',TRACE,85110272),'D5.4 A/B')
    initpin='c1b542c79a375328dad3ff4ece8fd76688d837ef584f2fed2fa67df3f3d87aab'
    init=pinned(trace/'A.init',initpin,25544)
    require(len(init)==25544 and init==pinned(trace/'B.init',initpin,25544) and image.count(init)==1,'D5.4 init')
    plan['init_sha256']=initpin
    keep['initramfs.cpio']=image
    plan['base_plan_sha256']=PLAN_HASH
    plan['files']['initramfs.cpio']=TRACE
    plan['purpose']='one-locked-diagnostic-d55'
    plan['required_records'][2:2]=['D54 ROOT 0755 OK','D52 STEP 1','D52 STEP 2','D52 STEP 3']
    print('D5-Plan, QEMU, D5.4 A/B OK. Worker gesperrt. Hostlimit 180 s.',flush=True)
    return plan,keep


def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
            os.getuid()==os.geteuid()!=0 and len(sys.argv)==2 and sys.argv[1] in ('--check','--boot-once'),
            'Als normaler Benutzer: python3.14 -ISB sofia-r7-d55.py --check oder --boot-once')
    os.umask(0o077)
    compile(PEER,'peer','exec')
    plan,keep=preflight()
    if sys.argv[1]=='--check':
        print('Kein Start. Versuch bereits reserviert:',os.path.lexists(MARKER))
        return
    require(not os.path.lexists(MARKER),'D5.5 bereits reserviert. Kein erneuter Start.')
    out=Path(tempfile.mkdtemp(prefix='r7-d55.',dir=BASE))
    print('Bericht',out,flush=True)
    with sealed('r7-kernel',keep['bzImage']) as a,sealed('r7-initramfs',keep['initramfs.cpio']) as b:
        evidence=handoff(a,b,out,plan)
    obs=evidence['observed']
    serial=(out/'serial.bin').read_bytes()
    for line in serial.splitlines():
        if line.startswith((b'R7 ',b'D52 ',b'D54 ')):print(repr(line[:220]))
    ok=(obs['returncode']==0 and obs['diagnostic'] is True and verdict(serial)
        and evidence['elapsed_seconds']<180 and evidence['slice_removed'] and evidence['parent_empty'])
    report=dict(evidence=evidence,base_plan_sha256=PLAN_HASH,trace_sha256=TRACE,diagnostic_passed=ok,worker_locked=True,
                production_enabled=False,independent_review=False,firmware_verified=False)
    print('QEMU-Exit',obs['returncode'],'Dauer',round(evidence['elapsed_seconds'],2),'s')
    print('result.json',save(out/'result.json',report))
    if not ok:sys.exit('D5.5 Gastdiagnose nicht bestanden. Kein erneuter Start.')
    print('D5.5 DIAGNOSE OK. Gast beendet. Worker gesperrt.')


if __name__=='__main__':
    main()
