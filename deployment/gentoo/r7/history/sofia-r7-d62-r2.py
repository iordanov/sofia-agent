"""Sofia r7 D6.2. One fixed in-guest security test suite."""
import os,sys,stat,hashlib,fcntl,json,subprocess,tempfile,errno
from pathlib import Path
from contextlib import contextmanager
import socket,struct,secrets,re,time,contextlib
BASE=Path.home()/'sofia-guest-r3'
MARKER=BASE/'r7-d62r2-7cvz6m4z.attempt'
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
import json
CASES=('cpu','tasks','timeout','memory')
def valid_metric(r,case):
    if type(r)!=dict or set(r)!=set('case status code ms empty removed marker readback throttle usage pids oom'.split()):
        return False
    if r['case']!=case or not all(r[k] is True for k in ('empty','removed','marker','readback')):
        return False
    if not all(type(r[k]) is int and 0<=r[k]<10**12 for k in ('ms','throttle','usage','pids','oom')):
        return False
    if case!='memory' and r['oom'] or case!='tasks' and r['pids']:
        return False
    if case=='timeout':
        return r['status']=='timeout' and r['code'] is None and 11900<=r['ms']<16000
    if type(r['code']) is not int or r['ms']>=12500:
        return False
    if case=='memory':
        return r['status']=='error' and r['code']!=0 and r['oom']>0
    return r['status']=='pass' and r['code']==0 and (
        (case=='cpu' and r['throttle']>0 and r['usage']>=1200000)
        or (case=='tasks' and r['pids']>0))

def verdict(data):
    if not data or len(data)>262144 or not data.endswith(b'\n'):return False
    if any(w in data.lower() for w in (b'kernel panic',b'invalid opcode',b'segfault',b'traceback',
           b'kernel bug',b'oops:',b'power_off failed',b'sofia-r7-trial')):return False
    rows=[x for x in data.replace(b'\r\n',b'\n').split(b'\n')
          if any(k in x for k in (b'R7 ',b'D52 ',b'D54 ',b'D61 ',b'D62 '))]
    if len(rows)!=13 or rows[:7]!=EXPECTED[:7] or rows[-2:]!=EXPECTED[-2:]:
        return False
    try:
        for line,case in zip(rows[7:11],CASES,strict=True):
            if not line.startswith(b'D62 METRIC ') or len(line)>512:return False
            r=json.loads(line[11:])
            if not valid_metric(r,case) or json.dumps(r,sort_keys=True,separators=(',',':')).encode()!=line[11:]:
                return False
    except (ValueError,TypeError,RecursionError):
        return False
    return True

PEER=r"""
import json
CASES=('cpu','tasks','timeout','memory')
def valid_metric(r,case):
    if type(r)!=dict or set(r)!=set('case status code ms empty removed marker readback throttle usage pids oom'.split()):
        return False
    if r['case']!=case or not all(r[k] is True for k in ('empty','removed','marker','readback')):
        return False
    if not all(type(r[k]) is int and 0<=r[k]<10**12 for k in ('ms','throttle','usage','pids','oom')):
        return False
    if case!='memory' and r['oom'] or case!='tasks' and r['pids']:
        return False
    if case=='timeout':
        return r['status']=='timeout' and r['code'] is None and 11900<=r['ms']<16000
    if type(r['code']) is not int or r['ms']>=12500:
        return False
    if case=='memory':
        return r['status']=='error' and r['code']!=0 and r['oom']>0
    return r['status']=='pass' and r['code']==0 and (
        (case=='cpu' and r['throttle']>0 and r['usage']>=1200000)
        or (case=='tasks' and r['pids']>0))

def verdict(data):
    if not data or len(data)>262144 or not data.endswith(b'\n'):return False
    if any(w in data.lower() for w in (b'kernel panic',b'invalid opcode',b'segfault',b'traceback',
           b'kernel bug',b'oops:',b'power_off failed',b'sofia-r7-trial')):return False
    rows=[x for x in data.replace(b'\r\n',b'\n').split(b'\n')
          if any(k in x for k in (b'R7 ',b'D52 ',b'D54 ',b'D61 ',b'D62 '))]
    if len(rows)!=13 or rows[:7]!=EXPECTED[:7] or rows[-2:]!=EXPECTED[-2:]:
        return False
    try:
        for line,case in zip(rows[7:11],CASES,strict=True):
            if not line.startswith(b'D62 METRIC ') or len(line)>512:return False
            r=json.loads(line[11:])
            if not valid_metric(r,case) or json.dumps(r,sort_keys=True,separators=(',',':')).encode()!=line[11:]:
                return False
    except (ValueError,TypeError,RecursionError):
        return False
    return True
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
    print('D6.2-r2 Einmaliger Sicherheitstest, TCG qemu64, 2 CPUs, 1 GiB, keine Gastnetze oder Hostfreigaben.')
    require(180 < plan['expires']-int(time.time())<=300,'stale job')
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
            folder=stack.enter_context(tempfile.TemporaryDirectory(dir='/tmp',prefix='sofia-d62-'))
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


SOURCES={'src/sofia/__init__.py': '5cc0a61449b1c91c49f61d876e858eaf6a4f29bce111b37e5df7c455f3887e72', 'src/sofia/adapters/__init__.py': '56b334371e1603d037fb4fe8ab64ee290cf17e4719b0b3d1e95a1dbed5737974', 'src/sofia/adapters/inbound/__init__.py': '2dbc831808e0844ac58224d2e5ec804940210a0ca95a9d892901d86ada4e714d', 'src/sofia/adapters/inbound/unix_peer.py': '64970337107e47e438ddd417ed028b6f77739b4e1d61f910c4297639461c033e', 'src/sofia/adapters/outbound/__init__.py': '73fe4fc54742f63f39098a2ddd3fca73dcc8a31a1d23e64efea1d766f77d9feb', 'src/sofia/adapters/outbound/development/__init__.py': 'cc925fc62f0124f47cda5f2f1687d625be1a1a406e3975e38f2d2ad7a04f61ea', 'src/sofia/adapters/outbound/development/engine.py': 'a876d3f4ca484e5a17de56cc7a6c0ea134e52ba0a61ed593f46e15d805975b9a', 'src/sofia/adapters/outbound/development/manifest.py': '38c21f9f9e67fa71c27c99abcbff3bc8a01b1f20a4fdbfc16c69f527eea8fbf4', 'src/sofia/adapters/outbound/development/workspace.py': '0de2f9052d7bba3def73a87f2d7d0d6ead6a3ee26ddb8d259fe8a3324c4121c7', 'src/sofia/adapters/outbound/fakes.py': '4477555e58d4d8d6e31d8d1a762509b0e5a701046642b88a52bde63dfb961766', 'src/sofia/adapters/outbound/linux.py': '8cb4f1064388a2418fe2a99d81992af24fe2d6b808d854d01e474f948334558c', 'src/sofia/adapters/outbound/model/__init__.py': 'e3bb716f97c6dbaa5c849a4e989ef60ed8cc3de804b6c3676aca535e7cf23b38', 'src/sofia/adapters/outbound/model/contracts.py': '045e5d66d701779e2a2f001e109881701d141e9e01ec5c3070dd555a8a79bf15', 'src/sofia/adapters/outbound/model/openai.py': 'a0c61a5902d38412182c174256a7d5ae0be7dc5807fc6a99e11bf3a130fdf480', 'src/sofia/adapters/outbound/model/provider.py': '3b0aec307f4c82126daae1dcfebeb7e5af829135bcf3d67d122afb98a1871124', 'src/sofia/adapters/outbound/storage/__init__.py': 'c7e674f63ff9f208ffabe276ffcc81b6c69902c4b207b49a225b6e81908ba3d7', 'src/sofia/adapters/outbound/storage/codec.py': '582a332c298b37e057db7240d96aaddb11d059f0d641d4ba8a9dc4824fc3121e', 'src/sofia/adapters/outbound/storage/schema.py': 'f0918fe3e6c2ef8b585f586e1eeb431f0bff1ac24d63915a0d7f9fcb4daa434e', 'src/sofia/adapters/outbound/storage/sqlite.py': '6004fb4668e1b93af62f8501d97fe1ac4e4b9b8ea2986f69490589b3b1c62f69', 'src/sofia/application/__init__.py': 'b2c130ece0e7b0e898aefb3d6b169f4d0485b193969bf3d163c02f878c7ad574', 'src/sofia/application/dto.py': '89b74051226c7851f1b22e28cb8831c415223afe4fdaceeac02a5f875d9b24ac', 'src/sofia/application/errors.py': 'dd5ba2fef042e0ca3f9b051b61eef1f93042f2dc6cccd4c7e5fb78205f1ffdbe', 'src/sofia/application/ports/__init__.py': 'd178bad661e65920987eec022d117fa976a352ec81bcb4afc22bc38214fcc9a3', 'src/sofia/application/security/__init__.py': 'a07e1356e81527d5cb7c44a39c838cc5cb7f6c0cca25503bc35dcd87809799d7', 'src/sofia/application/security/context.py': '4eea3f41546e2c425e43c1d31dd952beb417d120158ebf179140ea9d676573c4', 'src/sofia/application/security/gateway.py': 'e8c6274ec7ea6fed70e52c0409328455162b0e81eee03470293cf112a70648e4', 'src/sofia/application/security/rules.py': '503d66cc53c8f69905ce0714e56594fe4f4add9c1a6b336a96275adc630f43ac', 'src/sofia/application/services/__init__.py': 'fd36540c8edad9d8076d3ccfd70de47a96ac6f37e1243cfce7aea445fea2be67', 'src/sofia/application/services/approval.py': '9a7168e70813b97fc4ad09ac2da6841c5c8c9a84ebaf16097d013b0a477e7f19', 'src/sofia/application/services/common.py': 'edefe72076cf6677c4ff66560a5897b832655b5cc846feaec25c4ec604304df9', 'src/sofia/application/services/development.py': '35cb8267bb9ac88d1c0db45cbd79f8a5c26b7cdabcf498dfc18af1bcad5e6dcb', 'src/sofia/application/services/orchestration.py': '42374e031d44e45889d1da50f43bfffffafad220bf85a8775c0a3619bfb681d4', 'src/sofia/application/services/planning.py': '3a28a26725b6afdc36512e05abe44a69d78e49c7852c75e23f9da6255d44c240', 'src/sofia/application/services/projects.py': '1dc01977b50fc413c1ea3e9490609d3a2503969a512424fe1caded24c81c99b7', 'src/sofia/application/services/recovery.py': 'a57a5e3f5e8ba0979fe177bebf5c4f61d37819c088bc92d6571231d3135cc91f', 'src/sofia/application/services/security.py': '527cf11b5f0a593b9180ef151a512c2bbb84ef2749295752ef5bde80fb4c9886', 'src/sofia/application/services/tasks.py': '2285e9c9023a78b3a3ab8803124f9d8b9df623cff5f0bcc6301941070bef0664', 'src/sofia/application/use_cases/__init__.py': 'bb3e43705c9a1d720a4f410aad1eabd7990c38cceb61e23e73e01c127df5574a', 'src/sofia/bootstrap/__init__.py': '77d0af775cf031c1a3c1990068105d3eef7caad5ac8833ff2792d5074d0c7077', 'src/sofia/domain/__init__.py': '8714062cea64bc3dde311165afa477619906358e3e0287e641be700664ba479e', 'src/sofia/domain/entities.py': '52d00167f204d12e7cc4fa2c54020ac3b09f45d5dc36f5603d48dbc083010c61', 'src/sofia/domain/errors.py': '33de5f12b1b9246cd1ba4df69573d88549560f944d87f9f2eb0c60477d5c6ae4', 'src/sofia/domain/policies.py': 'acc102bf4f5d4a66939b26e3b092732b427a9d6b61961fc6600e21974ead2cbc', 'src/sofia/domain/task.py': 'beaeb860218f4087e2c4abe58f44eabff59e3442bdfcce7d7fea2ba23ab90d0d', 'src/sofia/domain/values.py': '21e6a4a5e39ff1f04bbbbf6b1d9f162840de16cb982e4a309957d9ed3c3c1e0c', 'src/sofia/infrastructure/__init__.py': 'e24993de72a29cfb975158ee35f0dbf8be4fca59b671181129fcedf84a579955', 'src/sofia/infrastructure/linux/__init__.py': 'fe4713d1b53461e1f1797e11ac0d3cd383f777431fbcdfbec5a721b74495ba6e', 'src/sofia/infrastructure/linux/__main__.py': '7c6c1569351c17fcfff844f3d9a6430d1ba25372bb3036b4bcdcde5ac1cf239e', 'src/sofia/infrastructure/linux/fd_transport.py': 'ac3f91ff1db10869b18271bd7a5dab78e46c21b4880fe4cb2bf15d5698592b1a', 'src/sofia/infrastructure/linux/filesystem.py': '674342ae4c7739af9850d14f0b3b93dc1c9983904b81eae297c09f047d32542a', 'src/sofia/infrastructure/linux/mount_inspection.py': 'c1007c712a7c2e401f7e285d6bcc1d2b105398684eeeac6b7eacab71bd90d9a1', 'src/sofia/infrastructure/linux/mount_sources.py': 'f6f485e73c5ef86068084d0a9e03556267a6ff7502f9aef73f2b1550f6cb30ce', 'src/sofia/infrastructure/linux/peer.py': '7c7a5a715f281614bc18e8d44f900fcb2ff492cd7f81a82dda3a285dbd0077e3', 'src/sofia/infrastructure/linux/preflight.py': '11a3714ba59dbabd8c2a36cf29902fdfa383bc2c588e6ca182dade434e669bfb', 'src/sofia/infrastructure/linux/romfs_image.py': '881320f5335fb13f4ceb81d37e9993ca42213a3d0e519a7e24a0337753d6c7d5', 'src/sofia/infrastructure/linux/romfs_verify.py': '80b43edc224c687f69951f0b9f5094d412492d7d48eb99bc1e1e012c43f28beb', 'src/sofia/infrastructure/linux/sandbox.py': '2e816454c8ea00daa55f28ad0322fde2aff0feade0f951eed60760bdf839d640', 'src/sofia/infrastructure/linux/sealed_tree.py': 'e5b32410cfbe2d03f117aeb9de5cd8346122a80dc296646a27f0ff914bea71c6', 'src/sofia/integration/__init__.py': '9b4b5ef299c8fe32207874437653b32a325171affa10325984853ae41ab0cf5a', 'src/sofia/integration/__main__.py': '86c49e0d78c51493d5d7628f03ff2d04dd19793364d8b497adeb9fbc54346b1a', 'src/sofia/integration/composition.py': 'a3d7b72025620bfd770c9f066e39764980e8212074c3629f4360eea940d76f3f', 'src/sofia/integration/config.py': '21e1365cef6fe359f6fe399b248f1fade2945399627c5ff231961509eef3cfda', 'src/sofia/integration/fd_handoff.py': '69d6e72db242c0d4a61d60a736f998bdaf2c1148b524c094c0ffbcbb18e9d19e', 'src/sofia/integration/fence_ipc.py': '85f39fee51695509a6555848d953332ab8bbadd213ccda064f64f5209fc072b0', 'src/sofia/integration/fence_operator.py': 'f5751c6898d3db0448fb25885c8fb5a904162e6cba9dfeffe653bf1d30baec55', 'src/sofia/integration/fence_sync.py': '856dde2d62dafd230e6e0d032c4f2b67055a2b4bfe08a36d1245a1a6766c06b2', 'src/sofia/integration/handoff_journal.py': 'c2b3c4c1c845ab5945f7460a85b2f982daf05afaf36e4a42e88449c012481c24', 'src/sofia/integration/handoff_watchdog.py': 'a9feadaf8f92b69b2c29836df19b35d1778076d64d90e5727cbb8ab17eee9389', 'src/sofia/integration/image_contract.py': '4453eb0d654213e5ec94321049591c7e7b90632d8559366d5dbd4fbf4007e5d3', 'src/sofia/integration/job_contract.py': '704ef48c840e0c952258c27acce084bfcd268d3f532c2437d2b3b62f27aa4c2f', 'src/sofia/integration/job_ipc.py': 'd13b7f45e34173da9664797a6ddf4ce1278eec8ca3f3c0e9b3ba4d2943d2a43f', 'src/sofia/integration/job_ledger.py': 'c0e49525d989fb7e0bc38b7252f8994384901fd96ee15de05a6720306d863372', 'src/sofia/integration/materialization.py': '69250c5d2e052befaa09b7b48906508710409c2bbb3d4554c6e29d8417581264', 'src/sofia/integration/mount_contract.py': 'ad4b653c2fdf42193a9a57b25cbccffa3568d0b5889687e7191e251ec096588d', 'src/sofia/integration/mount_provisioner.py': '7104d8f9bedcd3943a72f628b22d307a8b27f0d26c1b818c2ab46f2f0ad331b7', 'src/sofia/integration/policy_binding.py': 'b55b8058cc557ced881e631dc09eb805589f1e98eb31b8ce5aee10b359971235', 'src/sofia/integration/protocol.py': '99e44602b2b56d098b52fa494f757cb1ab6edb0b4d0a6c30314fd388bdc0f80e', 'src/sofia/integration/replay.py': '953b87e49f7ead735d5b2c1033d51743943e74e66222b55ba950332108ebed77', 'src/sofia/integration/rpc.py': '120d998e5c35adb12d00ac583370c436356167ad3ceab0aedb46e1c4e38a45cd', 'src/sofia/integration/vm_abi_r4.py': '07d30e40558377eaf8dd3eb0640bb25302b8488d1f003dc342ff40bdc146f257', 'src/sofia/integration/vm_acceptance.py': 'acf1988a25503ee9750b70c2ad01a6c0154d012a06c898fc98297491e56616dd', 'src/sofia/integration/vm_boot_review_r4.py': 'cef379d12fefb067446090dffd8cd7ad972bc6a8f6ba77dc179ecd04b8e7bce3', 'src/sofia/integration/vm_candidate_review.py': 'dddc15d0f599653e44ab1cde510b8747ee16ba456c1e957bee89471cfad4bcb7', 'src/sofia/integration/vm_cgroup.py': '4aa3366076249bb779d8f521a3225193659cae640e5b2bc46817a4a7f5c6195e', 'src/sofia/integration/vm_controller.py': '9e5036a66a138757a798eefbd23c194fc0b0f6aad793c0db346c56118281efb2', 'src/sofia/integration/vm_dependencies_r4.py': 'db9f9a5d789b94da1d744909ff8d74f65643f2148f665488f802504b4edb59d3', 'src/sofia/integration/vm_elf.py': '49e35ffc3cdf3fc970efa9f07585d569eea6693b79e2ae0da6414fd60e51d65b', 'src/sofia/integration/vm_guest_assets.py': 'a4e68891914df402fcf3b5a8e9a0d1ffd6b2a6b61ffcf79eedf02476974759bc', 'src/sofia/integration/vm_initramfs.py': '2a743cf923d971f663d9f60c52ed2a4fafbe2bfcf12c735b04821b9616e43b11', 'src/sofia/integration/vm_limits_r4.py': '2b7f32142b95ec136fb2fb3178e31ac1c0bce4f42af61ace48425b62cc4622e9', 'src/sofia/integration/vm_manager.py': '7b23b3747fb937b1f879c628b7f5d0b07c2e44a77c6e42bebdf0dcb3422e4401', 'src/sofia/integration/vm_offline_r4.py': 'd82235e88ee0608bd43faefc3bf29db23f859e4c0d1056cf8f9a11e1620ccbe6', 'src/sofia/integration/vm_provision_runtime.py': '24c52d0c8610dbc4d5be4db79c01657343d6be352ce99b3277d1e43514559b9e', 'src/sofia/integration/vm_provisioning.py': '16b907287fa1f7adb69797a0fe8d3fa9336c6631559717bac0f3369b5bb7632e', 'src/sofia/integration/vm_provisioning_journal.py': '713e0022ba0de556f88461feb8bfb2cfd76a12d49729ef3aa406104ef683d0c7', 'src/sofia/integration/vm_runtime.py': '9b7092aa7df5447434a27dc9f5bae98f36e782a4ae25ee7e6cac8baa41c887f6', 'src/sofia/integration/vm_systemd_read.py': 'a1e45e402efbb4f13b47218ba2b3ef09b5a8228113179e948d643504b3701d19', 'src/sofia/integration/worker_ipc.py': '18153f6b483293a443348809fe62f9cea6f673786e43e9737fbba7c31e550c85', 'deployment/gentoo/r7/assets.py': '2adc343dd48999f770515bf9e79258d08a713a68814f670c0e7f791e2b7a5fbb', 'deployment/gentoo/r7/d2_check.py': 'db7c8bee062c77dfa9af2758922c217237beda8eb467bde431e8826a0371c356', 'deployment/gentoo/r7/d4/d4_build.py': '515da306adb7debffe18ada3d7bef84a27d8cc9c76af72c3a720e4169f95206a', 'deployment/gentoo/r7/d4/d52.py': 'ff2911c9625c24eecbcb8f94062f391a6e5775a9dcdb781de43ad1f769f930db', 'deployment/gentoo/r7/d4/d54.py': '6c9e77e8b3082e8510e193b9e6c10db494a242fffe9c6b3fc569a959e1046693', 'deployment/gentoo/r7/d4/d5_review.py': 'c0540845fe1185590b6cf0d1dee6b4dba6e16ea1bd9d4b55e72a3cc2eb2aa5a2', 'deployment/gentoo/r7/d4/d6.py': 'e234650794624d5f9eebfe388b04ab7abbeab4d98b1ad9b552f1395763ed99c5', 'deployment/gentoo/r7/d4/gate.py': 'c15918d04a187e21b72ebe122bc8a9064f19cbc8aea79ddb082891c6084944db', 'deployment/gentoo/r7/d4/generic.py': 'f9099ea1a7d341198dc4b362a938fecb6eb57b0e016f064d307d555ef91623f6', 'deployment/gentoo/r7/fixture.py': 'e5a29c86f5d8f26f6aee3dc673d95350ca44b7507a149268f22695bd84314954', 'deployment/gentoo/r7/guest.py': 'e96e0dcc0a435b1cfae61c169230840db9c76e8847e7880de5c4414c7a4eb39c', 'deployment/gentoo/r7/identity.py': '34c90aec5c08755fbdf86fda3519b5e3e17adf3a695dc3dbbd82175b55391f26', 'deployment/gentoo/r7/prepare.py': '345dfc47f8fc289ae16d573bf426154d504e522382d2adcc48eeeaa0c075dd42', 'deployment/gentoo/r7/worker.py': '645f9e72655d97d88b80bd135fe4ec3f01d42f616be466f4bce1255fe91b93c5', 'deployment/gentoo/r5/probe.py': 'cd3d82793b093f81751360619aec6adfe588eca7f407a6416ab4fbb46217bde0', 'deployment/gentoo/r5/review.py': 'e1218f73bd09e075998f1fb55696943945569a13d56ac6bef3afd5c1f6027b2a'}
GUEST="def network_summary(raw):\n    import re\n    for line in raw.splitlines():\n        if re.fullmatch(rb'NETINFO [0-9]{1,3} [a-zA-Z0-9_,.-]{1,192} (?:-1|[0-9]{1,3}) (?:-1|[0-9]{1,3})',line):\n            _,n,names,routes,v6=line.decode('ascii').split()\n            return 'count='+n+' interfaces='+names+' ipv4_routes='+routes+' ipv6_entries='+v6\n    return 'unavailable'\n\ndef classify(raw):\n    for line in raw.splitlines():\n        if line.startswith(b'PROBE_RC=') and line[9:].isdigit() and len(line)<=12:\n            return 'probe-'+str(int(line[9:]))\n    for tag in ('ModuleNotFoundError','FileNotFoundError','PermissionError','OSError',\n                'SyntaxError','Permission denied','No such file','Illegal instruction',\n                'Fatal Python error','Operation not permitted','not found','bwrap:','make:'):\n        if tag.encode() in raw:\n            return tag.replace(' ','-')\n    return 'unclassified' if raw else 'no-output'\n\n\ndef run_tests():\n    import time\n    from dataclasses import replace\n    import hashlib\n    preflight()\n    import worker as w\n    from sofia.infrastructure.linux import sandbox as sb\n    params=Path('/proc/cmdline').read_text().split()\n    if [v for v in params if v.startswith('sofia.d62=')]!=['sofia.d62='+NONCE] or not 0<EXPIRES-time.time()<=310:\n        raise ValueError('scope')\n    config=replace(w.CONFIG,snapshot=Path('/var/lib/sofia/worker-inputs/d62'),snapshot_sha256=INPUT_PIN)\n    limits=sb.Limits(*w.BOUNDS)\n    if w.BOUNDS!=(12,256,100,4096,16,33554432):\n        raise ValueError('limits')\n    net=str(os.stat('/proc/self/ns/net').st_ino)\n    def counters(p):\n        return {k:int(v) for k,v in (line.split() for line in p.read_text().splitlines())}\n    def jobs():\n        return [p for p in config.cgroup.iterdir() if p.name.startswith('sofia-') and p.is_dir()]\n    original=sb._kill_and_confirm\n    collect=sb._collect\n    print('D62 START',NONCE,flush=True)\n    for case in ('cpu','tasks','timeout','memory'):\n        if jobs() or time.time()+12>=EXPIRES:\n            return 119\n        rec={}\n        sample=bytearray()\n        class Observe:\n            def __getattr__(self,key):\n                return getattr(os,key)\n            def read(self,fd,size):\n                part=os.read(fd,size)\n                sample.extend(part[:max(0,4096-len(sample))])\n                return part\n        def timed(proc,lim):\n            start=time.monotonic()\n            saved=sb.os\n            try:\n                sb.os=Observe()\n                obs=collect(proc,lim)\n            finally:\n                sb.os=saved\n            rec['ms']=int((time.monotonic()-start)*1000)\n            return obs\n        def monitor(group):\n            original(group)\n            rec['empty']=sb._empty(group)\n            rec['throttle']=counters(group/'cpu.stat')['nr_throttled']\n            rec['usage']=counters(group/'cpu.stat')['usage_usec']\n            rec['pids']=counters(group/'pids.events')['max']\n            rec['oom']=counters(group/'memory.events')['oom_kill']\n            rec['readback']=all((group/k).read_text().strip()==v for k,v in sb._controls(limits).items())\n        sb._collect=timed\n        sb._kill_and_confirm=monitor\n        try:\n            argv=('/usr/bin/make','-rR','-s','-f','Makefile',case,'NETID='+net,'TOKEN='+NONCE)\n            obs=sb.SandboxWorker(config).run(argv,limits)\n        finally:\n            sb._kill_and_confirm=original\n            sb._collect=collect\n        marker=('D62 '+case+' '+NONCE+'\\n').encode()\n        rec.update(case=case,status=obs.status,code=obs.exit_code,removed=not jobs(),\n                   marker=obs.output_size==len(marker) and obs.output_sha256==hashlib.sha256(marker).hexdigest())\n        print('D62 METRIC',json.dumps(rec,sort_keys=True,separators=(',',':')),flush=True)\n        if not valid_metric(rec,case):\n            if classify(bytes(sample))=='probe-84':\n                print('D62 NET',network_summary(bytes(sample)),flush=True)\n            print('D62 DIAG',case,classify(bytes(sample)),obs.output_size,obs.output_sha256,flush=True)\n            return 118\n    print('D62 COMPLETE',NONCE,flush=True)\n    return 0\n\nif __name__=='__main__':\n    try:\n        sys.exit(run_tests())\n    except Exception as exc:\n        print('D62 DENIED',type(exc).__name__,getattr(exc,'errno',None),flush=True)\n        sys.exit(125)\n"
VALIDATOR="import json\nCASES=('cpu','tasks','timeout','memory')\ndef valid_metric(r,case):\n    if type(r)!=dict or set(r)!=set('case status code ms empty removed marker readback throttle usage pids oom'.split()):\n        return False\n    if r['case']!=case or not all(r[k] is True for k in ('empty','removed','marker','readback')):\n        return False\n    if not all(type(r[k]) is int and 0<=r[k]<10**12 for k in ('ms','throttle','usage','pids','oom')):\n        return False\n    if case!='memory' and r['oom'] or case!='tasks' and r['pids']:\n        return False\n    if case=='timeout':\n        return r['status']=='timeout' and r['code'] is None and 11900<=r['ms']<16000\n    if type(r['code']) is not int or r['ms']>=12500:\n        return False\n    if case=='memory':\n        return r['status']=='error' and r['code']!=0 and r['oom']>0\n    return r['status']=='pass' and r['code']==0 and (\n        (case=='cpu' and r['throttle']>0 and r['usage']>=1200000)\n        or (case=='tasks' and r['pids']>0))\n\n"
PROBE=b'"""Fixed guest-only probes. No input from a project or the network."""\nimport os\nimport sys\nimport time\n\ndef net_report(interfaces):\n    allowed=\'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-\'\n    def safe(n):\n        return n if 0<len(n)<=15 and all(c in allowed for c in n) else \'unknown\'\n    def count(name,skip):\n        try:\n            with open(\'/proc/self/net/\'+name) as f:\n                return min(999,max(0,sum(1 for _ in f)-skip))\n        except OSError:\n            return -1\n    names=\',\'.join(safe(n) for n in interfaces[:12]) or \'none\'\n    return \'NETINFO %d %s %d %d\'%(min(999,len(interfaces)),names,count(\'route\',1),count(\'if_inet6\',0))\n\ndef main():\n    if len(sys.argv)!=4: return 71\n    if sys.argv[0]!=\'/input/probe.py\': return 72\n    if os.getcwd()!=\'/work/project\': return 73\n    if os.getuid()!=65534 or os.geteuid()!=65534: return 74\n    if os.getgid()!=65534: return 75\n    if os.getgroups(): return 76\n    if not sys.flags.isolated or not sys.flags.no_site: return 77\n    case,net,nonce=sys.argv[1:]\n    if not net.isdecimal() or len(nonce)!=32 or not nonce.isalnum():\n        return 82\n    if os.stat(\'/proc/self/ns/net\').st_ino==int(net):\n        return 83\n    with open(\'/proc/net/dev\') as f:\n        interfaces=[s.split(\':\')[0].strip() for s in f if \':\' in s]\n    if interfaces!=[\'lo\']:\n        print(net_report(interfaces),flush=True)\n        return 84\n    def mark():\n        os.write(1,(\'D62 \'+case+\' \'+nonce+\'\\n\').encode())\n    if case==\'cpu\':\n        child=os.fork()\n        start=time.process_time()\n        end=time.monotonic()+5\n        while time.process_time()-start<0.7 and time.monotonic()<end:\n            sum(range(1500))\n        ok=time.process_time()-start>=0.7\n        if not child:\n            os._exit(0 if ok else 85)\n        if os.waitpid(child,0)[1]: return 85\n        if not ok:\n            return 86\n        mark()\n    elif case==\'tasks\':\n        import threading\n        stop=threading.Event()\n        threads=[]\n        try:\n            for _ in range(16):\n                thread=threading.Thread(target=stop.wait,args=(5,))\n                try:\n                    thread.start()\n                except RuntimeError:\n                    if not threads:\n                        return 87\n                    mark()\n                    return 0\n                threads.append(thread)\n            return 88\n        finally:\n            stop.set()\n            for thread in threads:\n                thread.join()\n    elif case==\'timeout\':\n        mark()\n        time.sleep(20)\n        return 89\n    elif case==\'memory\':\n        mark()\n        blocks=[]\n        for _ in range(68):\n            blocks.append(bytearray(4*1024*1024))\n        return 90\n    else:\n        return 91\n    return 0\n\nif __name__==\'__main__\':\n    try:\n        rc=main()\n    except OSError as exc:\n        rc=100+min(99,abs(exc.errno or 0))\n    except Exception:\n        rc=200\n    if rc:\n        os.write(1,(\'PROBE_RC=%d\\n\'%rc).encode())\n    sys.exit(rc)\n'
MAKEFILE=b'.PHONY: cpu tasks timeout memory\ncpu tasks timeout memory:\n\t@/usr/bin/python3 -ISB /input/probe.py $@ $(NETID) $(TOKEN)\n'
def load_d6(folder):
    # Copy only the pinned Python source files into private storage; no Git hooks.
    root=BASE/'r7-d6-r1.3Fd8YQke/src'
    for name,pin in SOURCES.items():
        dest=folder/name
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(pinned(root/name,pin,4*1024**2))
    sys.path.insert(0,str(folder/'deployment/gentoo/r7/d4'))
    import d6
    return d6


def prior(q,image):
    serial=q.verify_run(BASE/'r7-d55.n9z0hzab')
    pins=q.image_pins(image)
    folder=BASE/'r7-trial-plan.wap6yh_x'
    report=q.simulate(pins)
    report['prior_serial']=serial
    pinned(folder/'trial-plan.json',sha(q.canonical(report)+b'\n'),65536)
    pinned(folder/'Makefile.preview',sha(q.w.MAKEFILE),4096)
    require(q.w.EXPECTED==b'SOFIA-R7-OK\n' and q.w.BOUNDS==(12,256,100,4096,16,33554432)
            and q.w.ARGV==('/usr/bin/make','-rR','-s','-f','Makefile','check'),'profile')
    return pins


def prior_trial(q):
    folder=BASE/'r7-d61.isd5rxlh'
    result=json.loads(pinned(folder/'result.json','0c5a4fc9ff9db76c54781d13c0c9af09a0c7aac9d12d665ac51c1c5df11f3585',65536))
    ev=result['evidence']
    binding=json.loads(pinned(folder/'binding.json',ev['binding'],65536))
    claim=json.loads(pinned(folder/'claim.json',ev['claim'],65536))
    serial=pinned(folder/'serial.bin',ev['observed']['serial'],262144)
    require(result['trial_passed'] is True and result['production_enabled'] is False
            and ev['binding']=='bfd776f4289decb6a18728ca53fe5e898da04035e4e104087018d00abd253609'
            and binding['claim']==ev['claim'] and binding['services']==ev['services']
            and claim['plan']['job_sha256']==result['job_sha256']
            and claim['plan']['base_image']==TRACE and ev['slice_removed'] and ev['parent_empty']
            and ev['pidfd_exit'] and ev['observed']['returncode']==0,'D6.1 evidence')
    packet=q.PREFIX+q.canonical(dict(version=1,job=result['job_sha256'],fence=1,status='pass',code=0,
                 production_enabled=False,size=12,sha256=sha(q.w.EXPECTED)))
    require([x for x in serial.splitlines() if x.startswith(q.PREFIX)]==[packet],'D6.1 receipt')


def synthetic(case):
    return dict(case=case,status=dict(memory='error',timeout='timeout').get(case,'pass'),
                code=dict(memory=-9,timeout=None).get(case,0),ms=12010 if case=='timeout' else 2000,
                empty=True,removed=True,marker=True,readback=True,usage=1500000,throttle=2,
                pids=int(case=='tasks'),oom=int(case=='memory'))


def build_image(q,image,nonce,expires):
    files,_=q.d.parse(image,True)
    gate='opt/sofia/r7/gate.py'
    name='var/lib/sofia/worker-inputs/d62'
    require(not any(p==name or p.startswith((name+'/','run/')) for p in files),'unexpected job')
    before=files[gate][1]
    require(before==q.d54.d52.instrument(q.read(q.HERE/'gate.py')),'unexpected gate')
    inputs={'Makefile':(0o444,MAKEFILE),'probe.py':(0o444,PROBE)}
    input_pin=q.a.tree(inputs)
    files[name]=(0o40755,b'')
    for key,(mode,b) in inputs.items():
        files[name+'/'+key]=(0o100000|mode,b)
    config=f'\nNONCE={nonce!r}\nEXPIRES={expires!r}\nINPUT_PIN={input_pin!r}\n'
    code=before.split(b'def authorize():',1)[0]+(config+VALIDATOR+GUEST).encode()
    compile(code,gate,'exec')
    compile(PROBE,'probe.py','exec')
    files[gate]=(0o100444,code)
    raw=q.g.pack(files)
    require(len(raw)<96*1024**2 and q.d.parse(raw,True)[0]==files,'trial image')
    return raw


def arm(q,plan,keep,nonce,expires):
    global PEER,EXPECTED
    image=build_image(q,keep['initramfs.cpio'],nonce,expires)
    pin=sha(image)
    keep['initramfs.cpio']=image
    EXPECTED=[v.encode() for v in plan['required_records'][:6]]+[
        b'D62 START '+nonce.encode(),b'D62 COMPLETE '+nonce.encode(),b'R7 D4 END 0']
    plan['files']['initramfs.cpio']=pin
    plan['required_records']=[x.decode() for x in EXPECTED]
    plan['kernel_parameters']='console=ttyS0,115200 rdinit=/init sofia.d62='+nonce+' -- sofia-r7-d4'
    plan.update(purpose='one-bounded-security-suite',worker_locked=False,boot_authorized=True,
                production_enabled=False,nonce=nonce,expires=expires,tests=list(CASES),
                limits=list(q.w.BOUNDS),base_image=TRACE,probe=sha(PROBE),makefile=sha(MAKEFILE))
    PEER=PEER.replace('15131648,85110272','15131648,'+str(len(image))).replace(TRACE,pin)
    PEER=PEER.replace('console=ttyS0,115200 rdinit=/init -- sofia-r7-d4',plan['kernel_parameters'])
    PEER='EXPECTED='+repr(EXPECTED)+'\n'+PEER
    require(pin in PEER and plan['kernel_parameters'] in PEER and TRACE not in PEER,'peer pins')
    compile(PEER,'peer','exec')


def selftest():
    lines=[b'D62 METRIC '+json.dumps(synthetic(x),sort_keys=True,separators=(',',':')).encode() for x in CASES]
    def packet(rows):
        return b'\r\n'.join(EXPECTED[:7]+rows+EXPECTED[7:])+b'\r\n'
    require(verdict(packet(lines)) and not verdict(packet(lines[::-1])) and
            not verdict(packet(lines+lines[:1])),'protocol')
    for key,case,value in [('throttle','cpu',0),('usage','cpu',0),('marker','cpu',False),
            ('oom','memory',0),('pids','tasks',0),('ms','timeout',100),('removed','timeout',False),
            ('empty','memory',False),('readback','cpu',False),('code','tasks',1)]:
        row=synthetic(case)
        row[key]=value
        require(not valid_metric(row,case),key)


def prior_failure():
    folder=BASE/'r7-d62.tq2zclid'
    r=json.loads(pinned(folder/'result.json','600232577523437608d2adc7a2c53d53689f00124952115b12e8bd212d876ac7',65536))
    e=r['evidence']
    raw=pinned(folder/'serial.bin',e['observed']['serial'],262144)
    require(r['tests_passed'] is False and not r['production_enabled'] and e['parent_empty']
            and e['slice_removed'] and e['pidfd_exit'] and e['observed']['returncode']==0,'D6.2 host')
    metrics=[json.loads(line[11:]) for line in raw.splitlines() if line.startswith(b'D62 METRIC ')]
    require(len(metrics)==1 and metrics[0]['case']=='cpu' and metrics[0]['code']==2
            and metrics[0]['marker'] is False and b'R7 D4 END 118' in raw,'D6.2 result')
    print('D6.2 bestätigt: CPU-Test ohne Marker, Host bereinigt.')


def confirm_r1():
    folder=BASE/'r7-d62r1.7cvz6m4z'
    r=json.loads(pinned(folder/'result.json','7b38427d97b542462cbe811abde32d1e970fae8c582a4151b4c41dcfed64e43e',65536))
    e=r['evidence']
    raw=pinned(folder/'serial.bin',e['observed']['serial'],262144)
    require(r['tests_passed'] is False and r['production_enabled'] is False and
            e['parent_empty'] and e['slice_removed'] and e['pidfd_exit'] and e['observed']['returncode']==0
            and b'D62 DIAG cpu probe-84 ' in raw,'D6.2-r1 evidence')
    print('r1: Netzprüfung 84 bestätigt. VM beendet.')
    raw=pinned(BASE/'r7-generic.hor7m_u0/A/kernel.config','df61aeb2a8bb7b4d5ef4f91accf553ad57b9c6ee7ea8081e99853f4f09582cb0',262144)
    keys=('IPV6_SIT','IPV6_TUNNEL','NET_IPGRE','IPV6_GRE','NET_IPIP','DUMMY','IFB','NET_IPGRE_DEMUX','NET_IPVTI','IPV6_VTI')
    print('NET CONFIG',','.join(k for k in keys if ('CONFIG_'+k+'=y').encode() in raw.splitlines()) or 'none')


def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
            os.getuid()==os.geteuid()!=0 and len(sys.argv)==2 and sys.argv[1] in ('--check','--run-once'),
            'python3.14 -ISB sofia-r7-d62-r2.py --check oder --run-once')
    os.umask(0o077)
    require(not os.path.lexists(MARKER),'D6.2 bereits reserviert, kein erneuter Start')
    plan,keep=preflight()
    with tempfile.TemporaryDirectory(dir=BASE,prefix='r7-src62.') as folder:
        q=load_d6(Path(folder))
        prior(q,keep['initramfs.cpio'])
        prior_trial(q)
        prior_failure()
        confirm_r1()
        print('D6.1 bestätigt. Testprofil: CPU, Netz, Tasks, Timeout, Speicher, Bereinigung.')
        live=sys.argv[1]=='--run-once'
        if live:
            require(sys.stdin.isatty() and sys.stdout.isatty(),'Terminal erforderlich')
            subprocess.run(['/usr/bin/sudo','-v'],check=True)
        nonce=secrets.token_hex(16) if live else '0'*32
        arm(q,plan,keep,nonce,int(time.time())+300 if live else 0)
        selftest()
        if not live:
            print('D6.2-r2 CHECK OK. Nur Simulation, keine VM.')
            return
        out=Path(tempfile.mkdtemp(prefix='r7-d62r2.',dir=BASE))
        print('Bericht',out,flush=True)
        with sealed('r7-kernel',keep['bzImage']) as a,sealed('r7-tests',keep['initramfs.cpio']) as b:
            evidence=handoff(a,b,out,plan)
        obs=evidence['observed']
        serial=(out/'serial.bin').read_bytes()
        for line in serial.splitlines():
            if line.startswith((b'R7 ',b'D52 ',b'D54 ',b'D62 ')):print(repr(line[:512]))
        ok=(obs['returncode']==0 and obs['diagnostic'] is True and verdict(serial)
            and evidence['elapsed_seconds']<180 and evidence['slice_removed'] and evidence['parent_empty']
            and evidence['pidfd_exit'] and int(time.time())<plan['expires'])
        report=dict(evidence=evidence,base_plan_sha256=PLAN_HASH,trial_sha256=plan['files']['initramfs.cpio'],
                    nonce=nonce,tests_passed=ok,production_enabled=False,
                    independent_review=False,firmware_verified=False)
        print('QEMU-Exit',obs['returncode'],'Dauer',round(evidence['elapsed_seconds'],2),'s')
        print('result.json',save(out/'result.json',report))
        if not ok:sys.exit('D6.2 nicht bestätigt. Kein automatischer Neustart.')
        print('D6.2 OK. Vier Prüfaufträge, VM beendet, kein Produktivbetrieb.')


if __name__=='__main__':
    main()
