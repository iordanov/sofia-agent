"""Sofia r7 D6.3-r2. One fixed in-guest security test suite."""
import os,sys,stat,hashlib,fcntl,json,subprocess,tempfile,errno
from pathlib import Path
from contextlib import contextmanager
import socket,struct,secrets,re,time,contextlib
BASE=Path.home()/'sofia-guest-r3'
MARKER=BASE/'r7-d63r1-bxs44fc.attempt'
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
for fd,size,expected in zip(fds,(15111168,85110272),(
 '4516706723de6e49a571deecb8f70c574e1cb86c4ea55e1ccad1537c2c0d5160',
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
    print('D6.3 Einmaliger Sicherheitstest, TCG qemu64, 2 CPUs, 1 GiB, keine Gastnetze oder Hostfreigaben.')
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
                and not state.st_mode&0o022 and (state.st_size>0 or digest==sha(b'')) and state.st_size<=cap,'Dateityp '+path.name)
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
    path='opt/sofia/'+SB
    require(files[path][0]==0o100444,'mode')
    files[path]=(0o100444,revised(files[path][1]))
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
    PEER=PEER.replace('15111168,85110272','15111168,'+str(len(image))).replace(TRACE,pin)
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
    print('D6.2 ALT NET CONFIG',','.join(k for k in keys if ('CONFIG_'+k+'=y').encode() in raw.splitlines()) or 'none')


REG_FILES={'.gitattributes': '9618185d97a7b73972851bc179ac276080c298f79adbc1847951e647f4254c27', '.gitignore': '7859f100e879892f5e0dc5c4649bbaed7086343e3f20b9c5fc4789bbc35737e1', 'CHANGELOG.md': 'e6a17687c52892b7b7480a139802bef8cec67380fb86abfcecf67f4fa77fd097', 'README.md': '8a3f6235c66332fda183e0e436432e3a8b32c2fbef725cf81e720f47a0abeee5', 'SECURITY.md': '2102392bb406321c76dbdacea7c46c677fe6023048577461cc9f99ecea83db1f', 'config/README.md': '3e1f6792ee5a45a06c8c82b6304ca175ec70df56241b49c9a8031d7ef729f488', 'config/examples/offline.json': 'da3f1150467149edd47133eb759902e861240a046a2f1538d452fc26501c5e10', 'config/examples/worker.env.example': 'e676ae9752a14201d91bf7aacc4f5117a7d9c22c47adc52c21a2ba8db1cee23e', 'deployment/README.md': '166c32849524c78c90df4e7740443cbabc661cda88e4797e61c28e724e51afc6', 'deployment/gentoo/README.md': '3753633384cfc5398bfa4474a95872cf0809c1678de21b2c780d9cc40f81b34b', 'deployment/gentoo/VM-ABNAHME-v0.11.1.md': '9d5003681009f69a5e4036a0b7fa44a32bb4447ff03029db8e1f9ec8adf5df94', 'deployment/gentoo/VM-ABNAHME-v0.11.2.md': '0c25d9b726ab1ddb94174eb228966498cf9b5e3c2c48b90526a326c1a5cc779f', 'deployment/gentoo/VM-ABNAHME-v0.11.3.md': '445dccc8b736dcdf9ccae75060a70d3e0dffd5453d8b619c0c4fdc47f412d4b2', 'deployment/gentoo/VM-ABNAHME-v0.11.4.md': '65abd0f30b2f72b9ef7ed263c42d6fdfde94ee87cee13b344a3305b0fb31d646', 'deployment/gentoo/VM-ABNAHME-v0.11.5.md': '27b4640e719e32f11e9fe28738a61c5ddbf99b7f8cd1fc26bc2d027403e63129', 'deployment/gentoo/VM-ABNAHME-v0.11.6.md': '017a677f2d67f6ce40ed1d93d20f33702957be15a3ec55d9ba072be4a394ba22', 'deployment/gentoo/VM-ABNAHME-v0.11.7.md': '891f9b104d8d0e316e15d2dd0a9c35dd4fe639eb3290f7b475d5018b7db7fca4', 'deployment/gentoo/VM-ABNAHME-v0.11.8.md': '572f5ebbe509a522401178f296019d1e8d2c2e20b4e6992eb10a2e88993d8d46', 'deployment/gentoo/VM-GAST-ASSETS-v0.11.8-r3.md': '409d948ee4ff188e7b003e8983b3ed6b0ff75a586de068b64bb8298d3b2a7679', 'deployment/gentoo/VM-MANAGER-v0.11.8-r2.md': 'ead9e3323384a59a0239276334f257d719a242a610569a8dc2bece146f9ebb3f', 'deployment/gentoo/VM-RUNTIME-v0.11.8-r1.md': 'cfbebb506afba37695b63cda9323a7c5e39071add90bddd12675416d9a2a8301', 'deployment/gentoo/VM-RUNTIME-v0.11.8-r2.md': '59764e3ac714e51574256e054ba8ed4a6e404dafa3da5370637f6ed496e9c985', 'deployment/gentoo/VM-RUNTIME-v0.11.8.md': '82ccddc7fcac43dd280245e1790fdb8fcf023b9f86561037494aaa53267912c3', 'deployment/gentoo/VM-WATCHDOG-v0.11.8-r1.md': '0a7a164cb2ab2366ca394e461c1bd8375a040b24ae1a1df15255a3c3c5e8cee7', 'deployment/gentoo/offline_guest_assets.py': 'a720ba3144fbe7449532210943b4e147fd63a903a8b43712aefa89b54cdb8228', 'deployment/gentoo/offline_image_probe.py': '7b76fd9018ead8f4c7a8936a6d6323141c5239f07290909a7193be1d44461390', 'deployment/gentoo/offline_mount_probe.py': 'ff92c8d3dec4852cbc783f06f5e19ee90f1f8b255dd1bce0f2c6d3e3277dbe5c', 'deployment/gentoo/offline_prepare_vm_runtime.py': '4e0cf28a5240b9386f685e5a19737346241cb9b21a8ac2a712c1d3876876f122', 'deployment/gentoo/offline_provisioner_probe.py': '97836afca619e86659b710bbdf29fed5c02e111d039901ab68fc3012aa9909a5', 'deployment/gentoo/offline_vm_acceptance_probe.py': 'cd5948bd057e6c7c1d9d3ab80c633f8c42b5ad8fa1b5099a0c08f3282635d5d4', 'deployment/gentoo/offline_vm_r2_probe.py': '3b83360f5b1a2f5620118827c84b953edc38ff8d0cffa31f7ae96a8daee7e996', 'deployment/gentoo/offline_vm_runtime_probe.py': '25900abccc4616abd5c25ca1734a0c3c11535ea85a5e9a0bc21651ea3142b600', 'deployment/gentoo/r4/init.c': 'd44a7ec3d1ac98bc52b7997f028fdf50db099a90e81af1aa8751d523543c51d0', 'deployment/gentoo/r4/lifecycle.h': '339fa51e30a3aaa9bade208767758095cb7b802cd0edd4c315503fc6c7e35ed1', 'deployment/gentoo/r4/probe.py': 'f5cc6df72a984bd2504e6baa2576bd35bd22ce40bf1708878e1e0cad04ada55b', 'deployment/gentoo/r5/init.c': 'ba681373e0ef7424a7689c359a815fc220d8001c8ce87ed8aac0d35cd03582d5', 'deployment/gentoo/r5/probe.py': 'cd3d82793b093f81751360619aec6adfe588eca7f407a6416ab4fbb46217bde0', 'deployment/gentoo/r5/review.py': 'e1218f73bd09e075998f1fb55696943945569a13d56ac6bef3afd5c1f6027b2a', 'deployment/gentoo/r5/supervise.h': 'e27457fe06f84bd2d0fb9ed4e1cf1d41ab508b1d402acaa616045c93475356c7', 'deployment/gentoo/r6/evidence.py': '73def713d8ca2066559c7539a20ec8b991b2422149404d99f9081aaafc783733', 'deployment/gentoo/r6/init.c': 'f427c8af8a47c5d51ac942edcf96e671a25854fdeefc8e0745e33379e862294a', 'deployment/gentoo/r6/probe.py': '24fe911ad505481436e5c24488b2f3ea6f9c1259c25599aa03b52353733e5883', 'deployment/gentoo/r6/replay.py': 'f9427ad378fc24a0b3777d8712f071ec6525f6182dce7120066c7e79a94770c1', 'deployment/gentoo/r6/supervise.h': '6eb98aa198cbc2454ec5c934ee883b60414cbdbd240724601097025ab180e1d5', 'deployment/gentoo/r6_preflight.py': 'db4b5b9a6380190d14156cf86c6ed6cce22969ae363e919ce2c88c53b51e1cc8', 'deployment/gentoo/r7/assets.py': '2adc343dd48999f770515bf9e79258d08a713a68814f670c0e7f791e2b7a5fbb', 'deployment/gentoo/r7/d2_check.py': 'db7c8bee062c77dfa9af2758922c217237beda8eb467bde431e8826a0371c356', 'deployment/gentoo/r7/d4/d4_build.py': '515da306adb7debffe18ada3d7bef84a27d8cc9c76af72c3a720e4169f95206a', 'deployment/gentoo/r7/d4/d52.py': 'ff2911c9625c24eecbcb8f94062f391a6e5775a9dcdb781de43ad1f769f930db', 'deployment/gentoo/r7/d4/d54.py': '6c9e77e8b3082e8510e193b9e6c10db494a242fffe9c6b3fc569a959e1046693', 'deployment/gentoo/r7/d4/d5_review.py': 'c0540845fe1185590b6cf0d1dee6b4dba6e16ea1bd9d4b55e72a3cc2eb2aa5a2', 'deployment/gentoo/r7/d4/d6.py': 'e234650794624d5f9eebfe388b04ab7abbeab4d98b1ad9b552f1395763ed99c5', 'deployment/gentoo/r7/d4/gate.py': 'c15918d04a187e21b72ebe122bc8a9064f19cbc8aea79ddb082891c6084944db', 'deployment/gentoo/r7/d4/generic.py': 'f9099ea1a7d341198dc4b362a938fecb6eb57b0e016f064d307d555ef91623f6', 'deployment/gentoo/r7/d4/init.c': '38631a3bda4adf5f31e99f793589ef92efdb8f1a5dd381c78da1b543ef9c3dce', 'deployment/gentoo/r7/fixture.py': 'e5a29c86f5d8f26f6aee3dc673d95350ca44b7507a149268f22695bd84314954', 'deployment/gentoo/r7/guest.py': 'e96e0dcc0a435b1cfae61c169230840db9c76e8847e7880de5c4414c7a4eb39c', 'deployment/gentoo/r7/identity.py': '34c90aec5c08755fbdf86fda3519b5e3e17adf3a695dc3dbbd82175b55391f26', 'deployment/gentoo/r7/kernel.fragment': '230d01d21972ae952201a8f9f89f6052d12fff38b2cbe8ef3361a1e2d1464e35', 'deployment/gentoo/r7/prepare.py': '345dfc47f8fc289ae16d573bf426154d504e522382d2adcc48eeeaa0c075dd42', 'deployment/gentoo/r7/worker.py': '645f9e72655d97d88b80bd135fe4ec3f01d42f616be466f4bce1255fe91b93c5', 'deployment/gentoo/review_r4.py': '2ccd62f28830d8a26982b9375b1299f89d970bf59b45c54809ce6f54ea9ea3db', 'deployment/gentoo/review_v4.py': '69418dab1e1cb1566dc5a6492a5bb9b46aaf4514c302b7399590b933c8b85a92', 'deployment/gentoo/sofia-vm-kernel.config': '10d1827aa5cc70acf34d0dc607c0ee4a48a25c0db9882b0d9575755aa891154c', 'deployment/gentoo/systemd/README.md': '503b16329981eeaed6b4ebf1a5a4dce25b2f5525de9534c44fb1f908a1d6bb5a', 'deployment/gentoo/systemd/sofia-agent-offline.service': '700c4ea5bf634e288746570d57b33ecd34a0f76f889787f426253be12a1f8f3d', 'deployment/gentoo/systemd/sofia-worker-health.service': '20ab0f900982d9442f26a7b2b1ea965c45de31aa1cee53229c161dffed4adcb6', 'deployment/gentoo/v4-candidate.json': 'd409f7684437523a809c02c3a0f9dee4facebe5106f943aa9018c35f620a24cb', 'deployment/gentoo/vm_guest_acceptance.py': '141331b5253bff0835e3982d7cb26c662e07fc2addf3794eaf49f6dd97833b01', 'deployment/gentoo/vm_mount_probe.py': '6d2154c24ec19a0f3d3bf54b5920e86d6f93f34d125618f8fd206dae0f4de892', 'deployment/gentoo/vm_provisioner_probe.py': '80784485bc727c07e0ad2ee12d24bb3de6bfa85b3b4d2a01bf2f4bb088b079d1', 'deployment/gentoo/worker_entry.py': '6f48311c446ec557ec2ecd62d35f854229cc910c9dca10d7cddbeb167c32fdad', 'deployment/gentoo/worker_probe.py': '979b91e32ee50a89fd9589653ce8bf903c2804b0dde10ae9fd8faa1e6894c69b', 'docs/adr/README.md': 'd03ba9b811bb38d12be9d3404dbdd9105fdbb2d3444c28ef0b2f08d3f74922cb', 'docs/application/v0.4.0/Application-Core.md': 'd45bce6452ac051e7517f2327537f9d990e40d4b83b9a87bb918d9226f872a16', 'docs/application/v0.4.0/Testbericht.txt': '2b07653a4f3d1607d551628685107de2af8728ac007c1497e506c89a00db3a77', 'docs/architecture/v0.2.0/Architekturentwurf.md': 'b002924209ea481b9d3f19cba5020e3490aabbe53666fcbeb7c7b465759f1f9a', 'docs/architecture/v0.2.0/uml/classes.dot': 'eea3c05cc682b05d8d507274e2da0c98b9b5f6a70283537749ee63770408b2b4', 'docs/architecture/v0.2.0/uml/classes.png': 'ff7e13f328de978cdca072236b7616b4de24b1eb749e94e313fc99e7f74cd7aa', 'docs/architecture/v0.2.0/uml/components.dot': '3cbe2c006497fabb37f367eb46b733b410f7659aa2e1130ca3e61aeedc2b05a9', 'docs/architecture/v0.2.0/uml/components.png': 'a384c928714c6de60950edbfc64c4fec9efbdedcf2b9e065d030a18709578623', 'docs/architecture/v0.2.0/uml/deployment.dot': '254d9995a29a446bf7ee527c29650ab231e24f8ae73b5771403741a50ff2bbfe', 'docs/architecture/v0.2.0/uml/deployment.png': '28c1ebb1e2c275d8b9872d09fe9735038bacabd93c24a2f22588b8c623703c12', 'docs/architecture/v0.2.0/uml/er.dot': '1817e4a7d52896bce4c6b37de7c1da22fb8d76b5c64a234d9222e00f49365db3', 'docs/architecture/v0.2.0/uml/er.png': '52fe39c4338634520a2740cfe75aa5aade2027921de40933f7556ee03c401d34', 'docs/architecture/v0.2.0/uml/layers.dot': 'fadd12977f2376f2bd0f37c3302ad4736df118d6458ce3055fee2ddc60be3638', 'docs/architecture/v0.2.0/uml/layers.png': '26c08cfd5987a4931c83384f2546d52a2b8a67eab5d975602abb75cdf09c39c6', 'docs/architecture/v0.2.0/uml/packages.dot': 'b8f25a12dc274f698e1ae43dc153b8dd1de20c9e367a86d423cf2cbbfb2886e9', 'docs/architecture/v0.2.0/uml/packages.png': '8c3b6f38551d92ed2df7e0f7ccfcb0fbcf4a7e3fbe14609292fa68d6ea6599a7', 'docs/architecture/v0.2.0/uml/sequence_build.dot': '0e609819a6f6606bb62680bee9920df3256130a5fcab681e24bc96eda9de303e', 'docs/architecture/v0.2.0/uml/sequence_build.png': '56e56cbc52b351d0c379a14095a0d0a9d8ea1d6bea4d05a7091d4b37ee0166cf', 'docs/development/v0.9.0/Development-Engine.md': '5400a2f10c318829cb69ba4e87515bc3a80ed348e7ee4d977d1114c6d50a26f2', 'docs/development/v0.9.0/Testbericht.txt': '73213dac370a97479d9c37ad74a00fa68bcf2776a3dd03b11eba679db054e097', 'docs/domain/v0.3.0/Domain-Modell.md': 'c415663378771928ea16f7100676f2871d6021e01e4e3d664c8995461026623c', 'docs/domain/v0.3.0/Testbericht.txt': '2567e2d530bb17969117e2ba3fbafbe61f1a872b7e4799ed9bd527b060514d2b', 'docs/integration/v0.10.0/Systemintegration.md': '6a51e79d1ea0af80ba18ec6a38c60becc4e7ba9cc485bc9157515ff6a2037559', 'docs/integration/v0.10.0/Testbericht.txt': '3d6d884f26e3f1cbf502555ef396da8b6b249cd7fe3b3ec8ba8e5f42f7d11c1f', 'docs/linux/v0.6.0/Linux-Infrastructure.md': '507412db83bd274c28ae4c1e07e9061a4d33aa914508baecd4484d45063ca6de', 'docs/linux/v0.6.0/Testbericht.txt': '77282b2eca37d9102751bbcf240914dceea1cce24f4a0342cb9027242063dfb8', 'docs/model/v0.7.0/KI-Integration.md': 'a36411940d21e1bb56e0840bda89a383d27f6f2b8413f905aa9eb09216d62158', 'docs/model/v0.7.0/Testbericht.txt': '12eae07126442875bdc7aa57146b80262f3fe4cf3be7a6b44eca2aabd5acf5c7', 'docs/persistence/v0.8.0/Persistent-Memory.md': 'fab6de88364df4469bfe5071babe4d4bb9823909b07b1d64dcb582df7a7a72e9', 'docs/persistence/v0.8.0/Testbericht.txt': '535e4e09125df58171c36cabfd2f47fb40ab5a0916ccf6588c56ab69859baf44', 'docs/releases/v0.1.0/Anforderungsspezifikation.pdf': '782d084c5687bee4850bcf626ee6053f73bc965fc8e249aed41e04bd654e5238', 'docs/releases/v0.1.0/SHA256SUMS': '79992be6dc68d28f6fffa1ead907cf09fb6caa1b67951872962d1bab4d8bb8eb', 'docs/releases/v0.10.0/SHA256SUMS': 'c4f84907a855ec410a8b3cd4daf7c6ef16d006dd1f432ab5e38bc201319a6a3d', 'docs/releases/v0.10.0/Systemintegration.pdf': '86d16cba7edc08e8ce88456311ef977e3ad4d277b7138d3ee3f89d04b18d5e39', 'docs/releases/v0.11.0/SHA256SUMS': '27017404846c127277d412c0137c7b4d361761c73fc68875215a29d2df62f03c', 'docs/releases/v0.11.0/Validierung-Sicherheitsabnahme.pdf': '21f3dfa8a1bd01da738015adb9f432356ae7bfc801b0a347946fd93cb27b1e07', 'docs/releases/v0.11.1/SHA256SUMS': '1494d359e16c7964f14b8e2d73c3f636aa4ddd322af432a236a56e6307a395db', 'docs/releases/v0.11.1/Worker-Zulassung-Fencing.pdf': '0ee23e321a1254498dbca7bab6386ff437eea18098cc4cba3f47998cd45425f1', 'docs/releases/v0.11.2/SHA256SUMS': 'eba13beae9cb004faf0a22bf53fee85367c6527f28d7d4f90cd8dca259aad033', 'docs/releases/v0.11.2/Sichere-Materialisierung.pdf': 'b7a0725e9c7535429774f7d9b5a2220f80df81c94a0a1760f7f89ef59b43b70b', 'docs/releases/v0.11.3/Fence-Synchronisation-Gesamtfreigabe.pdf': '36963e80f8897145a5528a25ba062f290e129f7818cb22366e241b7b861c5cd2', 'docs/releases/v0.11.3/SHA256SUMS': '12527683dcbeaa2ad76d507a00357bf28951f18bf1df86170d69585efe261578', 'docs/releases/v0.11.4/SHA256SUMS': '9c453e770714924dce0db6c62b079041218a5294b0d991986ede0b09a1854d2e', 'docs/releases/v0.11.4/Verifizierte-Images.pdf': '9f2a75c0457ab3d04694d1294fc8003a5b95e08e6706d083e868f0d73ee3f188', 'docs/releases/v0.11.5/SHA256SUMS': 'e6ebfc9d299d11764be640264abfc1715e3024697241f53a7aa62b9838d7c70e', 'docs/releases/v0.11.5/Sicherer-Mount-Provisioner.pdf': '61e4391459d4acdec904a0b920f83bf8add6d13fab682d5c7dffb19bbaa05239', 'docs/releases/v0.11.6/FD-Uebergabe-VM-Abnahme.pdf': '31fe448714300442e6598801822682cc37cdc40a365bd88048901c3743233d5b', 'docs/releases/v0.11.6/SHA256SUMS': 'd531cb90af60592556e2326f675105ac6710ad7274124dacf81097e5ebb83e0c', 'docs/releases/v0.11.7/Privilegierte-Provisioner-Integration.pdf': '2829294b8483497036e35c84574a4f430e2b34176d461f93a439c4886bc233b2', 'docs/releases/v0.11.7/SHA256SUMS': 'e8c8e50464ccb54404bde87189901591b184a01b21fad7b310d7114f886a4fea', 'docs/releases/v0.11.8-r1/Boot-Runtime-VM-Watchdog.pdf': '7249f247f4cb16876de915e827e551fc4e17b2bce3e378b222bfabc28bb0751b', 'docs/releases/v0.11.8-r1/SHA256SUMS': 'fa8a05fbb6ff85c6e37d4b80b1cbe613eac5c3fd508533e93b67096e6984cf6b', 'docs/releases/v0.11.8-r2/Runtime-Provisionierung.pdf': 'fadc9ce662e467a5dd9d3a76ea205f4613d1b365d3f92e9cec4b81a086372164', 'docs/releases/v0.11.8-r2/SHA256SUMS': '06e7b451b4ba85f67adee245de9260e1ba6dd2d19e8b30f5b3ea773cbc43ff8c', 'docs/releases/v0.11.8-r3/Offline-RC1.pdf': '7a575c04f6ed8b628611fec31529f093f672a4128af606e8776b942ee8920fc2', 'docs/releases/v0.11.8-r3/Reale-Gast-Assets.pdf': 'f9503c4f13bc6faf90486963c5533dbc7048812864e20e76abbcb60075b63186', 'docs/releases/v0.11.8-r3/SHA256SUMS': 'd50b2f294d74fd186bf094413810fdd1c45f6a55f75f93c347e3cac6b84e6be5', 'docs/releases/v0.11.8-r4/Offline.pdf': 'c34f1f9758323c33abdf8bfdd7d43b3cf5a103959c859a63f69b40c9d3e92386', 'docs/releases/v0.11.8-r4/SHA256SUMS': '6e18b9c043eb32269e9e0709892a933f107b506bf47a75698e8c8f825049aa7c', 'docs/releases/v0.11.8-r6/Offline-RC1.pdf': '1346f664c51d8a9a1136a8f0686054da1eb6480657072d25942708ffefb0d3ce', 'docs/releases/v0.11.8-r6/SHA256SUMS': '6844bdb16530cfa59271308b21ebe42c0f216c62e316815a29417ff72e7039b4', 'docs/releases/v0.11.8/Isolierte-VM-Sicherheitsabnahme.pdf': 'ba2f9b9abe9f1c0aac7bdd0e99224d62647c7a082fa953c0d955a1e1e4df54e9', 'docs/releases/v0.11.8/SHA256SUMS': '63b74211c13c6aae69b21339497995100f0b5858fc489ae2824c51a5576fa5fc', 'docs/releases/v0.2.0/Architekturentwurf.pdf': '2d2a070bf1308985b5e7030c949e6a59a4a5be508d9985f564f2c852af56ca50', 'docs/releases/v0.2.0/SHA256SUMS': '7903d2ab51b38b0b97847a2bff0f9d7857579cd6a3e61052c9b744ccc9344a00', 'docs/releases/v0.3.0/Domain-Modell.pdf': '339e5e08e764439158cb689f2c2c3266603fd4d43b24ac55f7168bc5a8063e28', 'docs/releases/v0.3.0/SHA256SUMS': '7ac9d64e7df6678c749ce3f71774fedfd00ee8f4743ba775ed2744802db2758f', 'docs/releases/v0.4.0/Application-Core.pdf': '6c35f4b0b336e26e5ea3be020feca8d3630045054fe680ec80ee2997d520219a', 'docs/releases/v0.4.0/SHA256SUMS': '9e14323f9d609e39f6e9a72011db84ac5740099a3c2ffbfc1c12c6fbab5148aa', 'docs/releases/v0.5.0/SHA256SUMS': '6575d70004d38c4070b03e03deb6e03ae0f49bb810d4a241c6991e9065ff3b6d', 'docs/releases/v0.5.0/Security-Engine.pdf': '7333c260576f907a8cd1a826a70f7b1560f63a3cc314d56595c5c94dfafa7b23', 'docs/releases/v0.6.0/Linux-Infrastructure.pdf': '2e33605ab8d1530e3370bb7df4c9d2f8f244945c2c2c6d5b3cb93af0cd5cb82e', 'docs/releases/v0.6.0/SHA256SUMS': '755ea4aac8b1415d34e5bf44190accdad9db873a3da908436e99a21e1111ee82', 'docs/releases/v0.7.0/KI-Integration.pdf': 'ed12ec09b48ba45824373d5eea394f9a17643e92632c73929d95ca4325a5186a', 'docs/releases/v0.7.0/SHA256SUMS': 'e5284963c937cfa13c79d6ce2d878b5260962464555a83e4dcd1b5e1b0dcd3e2', 'docs/releases/v0.8.0/Persistent-Memory.pdf': '8bfd71bb32c9cc4cc2ec6621133276152e394cdc958d883bb30ac8d753fe56cd', 'docs/releases/v0.8.0/SHA256SUMS': 'e5986ebb52f641446acf8e1612c24967118d2abd1200b8c0a09ab778c00fa7ee', 'docs/releases/v0.9.0/Development-Engine.pdf': '5c968bb0840917a97b6299067e47500452c2e3a8eec9ad6cb73865e731d6f04d', 'docs/releases/v0.9.0/SHA256SUMS': '3163909169b86fb4fda6635cb3794c0f897bb42fbc18ba9b9d4bbf074d88ef47', 'docs/security/v0.5.0/Security-Engine.md': 'bdd5ee862160733ad42361c5f2b740b6ced966feb17e6acd6cafaf29a12e8ccc', 'docs/security/v0.5.0/Testbericht.txt': '84efa29cc3f48c9d94536de32deb4fdd44aff9011aa8a8808dd56edfb3781ea0', 'docs/validation/v0.11.0/Testbericht.txt': 'a8cab001bc1a0bd785233912daf54808ac129e606a9ea849ba29a55a90cdcd7b', 'docs/validation/v0.11.0/Validierung-Sicherheitsabnahme.md': '97ea8ed235e00edf05e7af59f355924c32ac2a8ed53085eba4c3e9b518450a37', 'docs/validation/v0.11.1/Testbericht.txt': 'c260a2676bacee2e207479f2ac5799c4b42ab7fe680c6cd79f9c3cddfbbba807', 'docs/validation/v0.11.1/Worker-Zulassung-Fencing.md': 'a3bbf3ca3372912901affdfe0b4f55f17458a7c56ea0d6a9912bcc5e6ccb7dc7', 'docs/validation/v0.11.2/Sichere-Materialisierung.md': 'fa41859f6777f28eecd6cb6ef77d41bc1bd16f4d4321767d1dfef7a1445808c2', 'docs/validation/v0.11.2/Testbericht.txt': '9f36adc4668d17751f358f641bd0b5a98725e47b6529618249be2515348a8aca', 'docs/validation/v0.11.3/Fence-Synchronisation-Gesamtfreigabe.md': '1a33f413b54c4f003837429b6396a2cf234241295c6c013d359ec5401566bf54', 'docs/validation/v0.11.3/Testbericht.txt': '2e68fc2fec3ad3c9f81736989a48249b7cae65af9542c2ac369339fb6ea4038a', 'docs/validation/v0.11.4/Testbericht.txt': '38aed92ccdbd2c4b5a4eb119ac76693d4eba9a51a582b7a103feb0c80cea48ef', 'docs/validation/v0.11.4/Verifizierte-Images.md': '9460e2bcb03b55e85fd57f9b5c17f1c91a54aff14dc33b0fbf5ca90e8a1b6971', 'docs/validation/v0.11.5/Sicherer-Mount-Provisioner.md': '3a57a0213ad9f9b4ffef7721f4448802bb6e4e968d29de41fffee8d1e868409c', 'docs/validation/v0.11.5/Testbericht.txt': 'e5efd841daecc3e6ef566057888f64f8e58aed6007948819cb9931987e7e4160', 'docs/validation/v0.11.6/FD-Uebergabe-VM-Abnahme.md': '052c954f80339c12fb16ad9325d91e05879513628773751443e972f5428021ea', 'docs/validation/v0.11.6/Testbericht.txt': '0a1c6b630d49bb0b0145ad54570022f30b8976faa5a289327f1de445066b1d0a', 'docs/validation/v0.11.7/Privilegierte-Provisioner-Integration.md': '056a6bd516403430b30ddb3edd1fb2ee89890b5af56178eb7b4b647c5164585d', 'docs/validation/v0.11.7/Roadmap-v1.0.0.md': '6082b3dcfc540972bb9e3af49c432a42874e56f18b5a8044fd6ac433a59bac2f', 'docs/validation/v0.11.7/Testbericht.txt': '2b4d3ad7883d09cb688005537eb7c3bbb9e65b78bf472b3f7ae3f17d2ec20400', 'docs/validation/v0.11.8-r1/Boot-Runtime-VM-Watchdog.md': '52018b58a8a60ee8f71afdb20749851465a80e4b41c2e0d349fd33b6b7e4c4fe', 'docs/validation/v0.11.8-r1/Roadmap-v1.0.0.md': 'b02748fa48bb56615da6b9d35e9cf1d5b02c52416ef690c840ed95a8f00e110c', 'docs/validation/v0.11.8-r1/Testbericht.txt': 'c55d7caf2a80ea4667cecfb3f0a95a5093026c778c3d1d096f08f92154bd9e0b', 'docs/validation/v0.11.8-r2/Roadmap-v1.0.0.md': '49d5c72ebc38a05bea6d637f40f6c6b30db2469e1a57d949da114a65886535de', 'docs/validation/v0.11.8-r2/Runtime-Provisionierung.md': '0ce7de28f3de1dd3ce9f8458ff81b2291b940cac53341abcc54d775e08631f38', 'docs/validation/v0.11.8-r2/Testbericht.txt': '04f7abd776db1ec296f847ed15771f30658b33597506f722a7eb4024d00679f3', 'docs/validation/v0.11.8-r3/Offline-v4.md': '36445438bcf648b77ff3c83a55e3c03229b58406cd06ab24752a7f7ed497444b', 'docs/validation/v0.11.8-r3/QEMU-Modell.md': '49ee4fabff0dc1d50530a583ac23aaed3df12f73424c04c473f151049876ab3b', 'docs/validation/v0.11.8-r3/Reale-Gast-Assets.md': '8316e43f5176523ce1c127f8da09bb0d24b47390098bb020f299810cd148d45e', 'docs/validation/v0.11.8-r3/Roadmap-v1.0.0.md': 'cebd0c93bfd9285db4b31b6e8c80bb5360eec874ce6f5bbf1b3395823343ef07', 'docs/validation/v0.11.8-r3/Testbericht.txt': '38ae735f938b94530e60db88ff72d0133bea6a6951c2c586e5ea95324db85b5a', 'docs/validation/v0.11.8-r3/v4-inputs.json': 'cfbadb3aa19a58e62fb8aeebc1d61488ccdf9c55468bef41ea9c94330f248f64', 'docs/validation/v0.11.8-r4/Offline.md': 'f0b405d649992b0266a8b320967cb1d3746706bc9317d926ab333c00c7f64c2e', 'docs/validation/v0.11.8-r4/rc1.json': 'e2391a56d2d2fa9b586aa24cb6db14c6488dc6a6d52f436f3ec091e9d40f3e3b', 'docs/validation/v0.11.8-r4/reference.json': 'be39fedf5a9d7d0c01360e5d730f76a5571ccecfb57cbed1b12d5d0d4bca218c', 'docs/validation/v0.11.8-r5/Offline.md': '138b0072c10e9c045785f216c43c983900e43b97a49a1e38261e980af5bf2e27', 'docs/validation/v0.11.8-r6/RC1.md': '9b63d547cdd93c50d35ac009572e368d5c281d8d65b1fa615ea84b16a6a16c3f', 'docs/validation/v0.11.8-r6/Vorlauf.md': 'da4bcd6a2f234dfde3f90c29ecbd7ba3de6cb8a8188aec2855a290f4cf3b3917', 'docs/validation/v0.11.8-r6/pins.json': 'a958eafa534e08f9fd216128795189523dc8e30e6d15ac9627bd700f1859cdd5', 'docs/validation/v0.11.8-r7/D1.md': '2eed36e03eb97e473753cc680d089ccf5e13d323a87f58dad3fa59605e6b30ac', 'docs/validation/v0.11.8-r7/D3.md': 'fea29be47869d7eabf0c0aedf9f45c73d53d72cf254fd17420664f2498f60a91', 'docs/validation/v0.11.8-r7/D4.md': 'f730d4e272f28b890e05726a987435db6b80672afba7c1f77cb35a33f87e9f33', 'docs/validation/v0.11.8-r7/D43.md': 'cead03c4e1e116d2c7b72280c7101ec2142230301bc0b8e884df5fea71b6048c', 'docs/validation/v0.11.8-r7/D6.md': 'e0e410c60d8a81b47e2920bbbcf552cc2f4e49a1aba985b891bd4d94d176673b', 'docs/validation/v0.11.8/Isolierte-VM-Sicherheitsabnahme.md': '8d2f9e16fbac8145b732832be03aa4bfc08e4ea9b081674dcaa8f6ec79ec2b4d', 'docs/validation/v0.11.8/Roadmap-v1.0.0.md': 'd3f3e79743107154c41371d1e30f528995ad47e2e2ed3aad14a7280f35f591ee', 'docs/validation/v0.11.8/Testbericht.txt': 'b794ec1cef0d1b67f69d5f88439f7958ebb5b7d57ce3bb907fca2d302eba8d47', 'pyproject.toml': 'b2dcebe17cadec08207f2d8d398757d208eff5a66c38602804950d3d53079580', 'src/README.md': 'b5c9d11736d6851b252da5ab857346ed653bf362d3199f6dadf423ee9a3000a7', 'src/sofia/__init__.py': '5cc0a61449b1c91c49f61d876e858eaf6a4f29bce111b37e5df7c455f3887e72', 'src/sofia/adapters/__init__.py': '56b334371e1603d037fb4fe8ab64ee290cf17e4719b0b3d1e95a1dbed5737974', 'src/sofia/adapters/inbound/__init__.py': '2dbc831808e0844ac58224d2e5ec804940210a0ca95a9d892901d86ada4e714d', 'src/sofia/adapters/inbound/unix_peer.py': '64970337107e47e438ddd417ed028b6f77739b4e1d61f910c4297639461c033e', 'src/sofia/adapters/outbound/__init__.py': '73fe4fc54742f63f39098a2ddd3fca73dcc8a31a1d23e64efea1d766f77d9feb', 'src/sofia/adapters/outbound/development/__init__.py': 'cc925fc62f0124f47cda5f2f1687d625be1a1a406e3975e38f2d2ad7a04f61ea', 'src/sofia/adapters/outbound/development/engine.py': 'a876d3f4ca484e5a17de56cc7a6c0ea134e52ba0a61ed593f46e15d805975b9a', 'src/sofia/adapters/outbound/development/manifest.py': '38c21f9f9e67fa71c27c99abcbff3bc8a01b1f20a4fdbfc16c69f527eea8fbf4', 'src/sofia/adapters/outbound/development/workspace.py': '0de2f9052d7bba3def73a87f2d7d0d6ead6a3ee26ddb8d259fe8a3324c4121c7', 'src/sofia/adapters/outbound/fakes.py': '4477555e58d4d8d6e31d8d1a762509b0e5a701046642b88a52bde63dfb961766', 'src/sofia/adapters/outbound/linux.py': '8cb4f1064388a2418fe2a99d81992af24fe2d6b808d854d01e474f948334558c', 'src/sofia/adapters/outbound/model/__init__.py': 'e3bb716f97c6dbaa5c849a4e989ef60ed8cc3de804b6c3676aca535e7cf23b38', 'src/sofia/adapters/outbound/model/contracts.py': '045e5d66d701779e2a2f001e109881701d141e9e01ec5c3070dd555a8a79bf15', 'src/sofia/adapters/outbound/model/openai.py': 'a0c61a5902d38412182c174256a7d5ae0be7dc5807fc6a99e11bf3a130fdf480', 'src/sofia/adapters/outbound/model/provider.py': '3b0aec307f4c82126daae1dcfebeb7e5af829135bcf3d67d122afb98a1871124', 'src/sofia/adapters/outbound/storage/__init__.py': 'c7e674f63ff9f208ffabe276ffcc81b6c69902c4b207b49a225b6e81908ba3d7', 'src/sofia/adapters/outbound/storage/codec.py': '582a332c298b37e057db7240d96aaddb11d059f0d641d4ba8a9dc4824fc3121e', 'src/sofia/adapters/outbound/storage/schema.py': 'f0918fe3e6c2ef8b585f586e1eeb431f0bff1ac24d63915a0d7f9fcb4daa434e', 'src/sofia/adapters/outbound/storage/sqlite.py': '6004fb4668e1b93af62f8501d97fe1ac4e4b9b8ea2986f69490589b3b1c62f69', 'src/sofia/application/__init__.py': 'b2c130ece0e7b0e898aefb3d6b169f4d0485b193969bf3d163c02f878c7ad574', 'src/sofia/application/dto.py': '89b74051226c7851f1b22e28cb8831c415223afe4fdaceeac02a5f875d9b24ac', 'src/sofia/application/errors.py': 'dd5ba2fef042e0ca3f9b051b61eef1f93042f2dc6cccd4c7e5fb78205f1ffdbe', 'src/sofia/application/ports/__init__.py': 'd178bad661e65920987eec022d117fa976a352ec81bcb4afc22bc38214fcc9a3', 'src/sofia/application/security/__init__.py': 'a07e1356e81527d5cb7c44a39c838cc5cb7f6c0cca25503bc35dcd87809799d7', 'src/sofia/application/security/context.py': '4eea3f41546e2c425e43c1d31dd952beb417d120158ebf179140ea9d676573c4', 'src/sofia/application/security/gateway.py': 'e8c6274ec7ea6fed70e52c0409328455162b0e81eee03470293cf112a70648e4', 'src/sofia/application/security/rules.py': '503d66cc53c8f69905ce0714e56594fe4f4add9c1a6b336a96275adc630f43ac', 'src/sofia/application/services/__init__.py': 'fd36540c8edad9d8076d3ccfd70de47a96ac6f37e1243cfce7aea445fea2be67', 'src/sofia/application/services/approval.py': '9a7168e70813b97fc4ad09ac2da6841c5c8c9a84ebaf16097d013b0a477e7f19', 'src/sofia/application/services/common.py': 'edefe72076cf6677c4ff66560a5897b832655b5cc846feaec25c4ec604304df9', 'src/sofia/application/services/development.py': '35cb8267bb9ac88d1c0db45cbd79f8a5c26b7cdabcf498dfc18af1bcad5e6dcb', 'src/sofia/application/services/orchestration.py': '42374e031d44e45889d1da50f43bfffffafad220bf85a8775c0a3619bfb681d4', 'src/sofia/application/services/planning.py': '3a28a26725b6afdc36512e05abe44a69d78e49c7852c75e23f9da6255d44c240', 'src/sofia/application/services/projects.py': '1dc01977b50fc413c1ea3e9490609d3a2503969a512424fe1caded24c81c99b7', 'src/sofia/application/services/recovery.py': 'a57a5e3f5e8ba0979fe177bebf5c4f61d37819c088bc92d6571231d3135cc91f', 'src/sofia/application/services/security.py': '527cf11b5f0a593b9180ef151a512c2bbb84ef2749295752ef5bde80fb4c9886', 'src/sofia/application/services/tasks.py': '2285e9c9023a78b3a3ab8803124f9d8b9df623cff5f0bcc6301941070bef0664', 'src/sofia/application/use_cases/__init__.py': 'bb3e43705c9a1d720a4f410aad1eabd7990c38cceb61e23e73e01c127df5574a', 'src/sofia/bootstrap/__init__.py': '77d0af775cf031c1a3c1990068105d3eef7caad5ac8833ff2792d5074d0c7077', 'src/sofia/domain/__init__.py': '8714062cea64bc3dde311165afa477619906358e3e0287e641be700664ba479e', 'src/sofia/domain/entities.py': '52d00167f204d12e7cc4fa2c54020ac3b09f45d5dc36f5603d48dbc083010c61', 'src/sofia/domain/errors.py': '33de5f12b1b9246cd1ba4df69573d88549560f944d87f9f2eb0c60477d5c6ae4', 'src/sofia/domain/policies.py': 'acc102bf4f5d4a66939b26e3b092732b427a9d6b61961fc6600e21974ead2cbc', 'src/sofia/domain/task.py': 'beaeb860218f4087e2c4abe58f44eabff59e3442bdfcce7d7fea2ba23ab90d0d', 'src/sofia/domain/values.py': '21e6a4a5e39ff1f04bbbbf6b1d9f162840de16cb982e4a309957d9ed3c3c1e0c', 'src/sofia/infrastructure/__init__.py': 'e24993de72a29cfb975158ee35f0dbf8be4fca59b671181129fcedf84a579955', 'src/sofia/infrastructure/linux/__init__.py': 'fe4713d1b53461e1f1797e11ac0d3cd383f777431fbcdfbec5a721b74495ba6e', 'src/sofia/infrastructure/linux/__main__.py': '7c6c1569351c17fcfff844f3d9a6430d1ba25372bb3036b4bcdcde5ac1cf239e', 'src/sofia/infrastructure/linux/fd_transport.py': 'ac3f91ff1db10869b18271bd7a5dab78e46c21b4880fe4cb2bf15d5698592b1a', 'src/sofia/infrastructure/linux/filesystem.py': '674342ae4c7739af9850d14f0b3b93dc1c9983904b81eae297c09f047d32542a', 'src/sofia/infrastructure/linux/mount_inspection.py': 'c1007c712a7c2e401f7e285d6bcc1d2b105398684eeeac6b7eacab71bd90d9a1', 'src/sofia/infrastructure/linux/mount_sources.py': 'f6f485e73c5ef86068084d0a9e03556267a6ff7502f9aef73f2b1550f6cb30ce', 'src/sofia/infrastructure/linux/peer.py': '7c7a5a715f281614bc18e8d44f900fcb2ff492cd7f81a82dda3a285dbd0077e3', 'src/sofia/infrastructure/linux/preflight.py': '11a3714ba59dbabd8c2a36cf29902fdfa383bc2c588e6ca182dade434e669bfb', 'src/sofia/infrastructure/linux/romfs_image.py': '881320f5335fb13f4ceb81d37e9993ca42213a3d0e519a7e24a0337753d6c7d5', 'src/sofia/infrastructure/linux/romfs_verify.py': '80b43edc224c687f69951f0b9f5094d412492d7d48eb99bc1e1e012c43f28beb', 'src/sofia/infrastructure/linux/sandbox.py': '2e816454c8ea00daa55f28ad0322fde2aff0feade0f951eed60760bdf839d640', 'src/sofia/infrastructure/linux/sealed_tree.py': 'e5b32410cfbe2d03f117aeb9de5cd8346122a80dc296646a27f0ff914bea71c6', 'src/sofia/integration/__init__.py': '9b4b5ef299c8fe32207874437653b32a325171affa10325984853ae41ab0cf5a', 'src/sofia/integration/__main__.py': '86c49e0d78c51493d5d7628f03ff2d04dd19793364d8b497adeb9fbc54346b1a', 'src/sofia/integration/composition.py': 'a3d7b72025620bfd770c9f066e39764980e8212074c3629f4360eea940d76f3f', 'src/sofia/integration/config.py': '21e1365cef6fe359f6fe399b248f1fade2945399627c5ff231961509eef3cfda', 'src/sofia/integration/fd_handoff.py': '69d6e72db242c0d4a61d60a736f998bdaf2c1148b524c094c0ffbcbb18e9d19e', 'src/sofia/integration/fence_ipc.py': '85f39fee51695509a6555848d953332ab8bbadd213ccda064f64f5209fc072b0', 'src/sofia/integration/fence_operator.py': 'f5751c6898d3db0448fb25885c8fb5a904162e6cba9dfeffe653bf1d30baec55', 'src/sofia/integration/fence_sync.py': '856dde2d62dafd230e6e0d032c4f2b67055a2b4bfe08a36d1245a1a6766c06b2', 'src/sofia/integration/handoff_journal.py': 'c2b3c4c1c845ab5945f7460a85b2f982daf05afaf36e4a42e88449c012481c24', 'src/sofia/integration/handoff_watchdog.py': 'a9feadaf8f92b69b2c29836df19b35d1778076d64d90e5727cbb8ab17eee9389', 'src/sofia/integration/image_contract.py': '4453eb0d654213e5ec94321049591c7e7b90632d8559366d5dbd4fbf4007e5d3', 'src/sofia/integration/job_contract.py': '704ef48c840e0c952258c27acce084bfcd268d3f532c2437d2b3b62f27aa4c2f', 'src/sofia/integration/job_ipc.py': 'd13b7f45e34173da9664797a6ddf4ce1278eec8ca3f3c0e9b3ba4d2943d2a43f', 'src/sofia/integration/job_ledger.py': 'c0e49525d989fb7e0bc38b7252f8994384901fd96ee15de05a6720306d863372', 'src/sofia/integration/materialization.py': '69250c5d2e052befaa09b7b48906508710409c2bbb3d4554c6e29d8417581264', 'src/sofia/integration/mount_contract.py': 'ad4b653c2fdf42193a9a57b25cbccffa3568d0b5889687e7191e251ec096588d', 'src/sofia/integration/mount_provisioner.py': '7104d8f9bedcd3943a72f628b22d307a8b27f0d26c1b818c2ab46f2f0ad331b7', 'src/sofia/integration/policy_binding.py': 'b55b8058cc557ced881e631dc09eb805589f1e98eb31b8ce5aee10b359971235', 'src/sofia/integration/protocol.py': '99e44602b2b56d098b52fa494f757cb1ab6edb0b4d0a6c30314fd388bdc0f80e', 'src/sofia/integration/replay.py': '953b87e49f7ead735d5b2c1033d51743943e74e66222b55ba950332108ebed77', 'src/sofia/integration/rpc.py': '120d998e5c35adb12d00ac583370c436356167ad3ceab0aedb46e1c4e38a45cd', 'src/sofia/integration/vm_abi_r4.py': '07d30e40558377eaf8dd3eb0640bb25302b8488d1f003dc342ff40bdc146f257', 'src/sofia/integration/vm_acceptance.py': 'acf1988a25503ee9750b70c2ad01a6c0154d012a06c898fc98297491e56616dd', 'src/sofia/integration/vm_boot_review_r4.py': 'cef379d12fefb067446090dffd8cd7ad972bc6a8f6ba77dc179ecd04b8e7bce3', 'src/sofia/integration/vm_candidate_review.py': 'dddc15d0f599653e44ab1cde510b8747ee16ba456c1e957bee89471cfad4bcb7', 'src/sofia/integration/vm_cgroup.py': '4aa3366076249bb779d8f521a3225193659cae640e5b2bc46817a4a7f5c6195e', 'src/sofia/integration/vm_controller.py': '9e5036a66a138757a798eefbd23c194fc0b0f6aad793c0db346c56118281efb2', 'src/sofia/integration/vm_dependencies_r4.py': 'db9f9a5d789b94da1d744909ff8d74f65643f2148f665488f802504b4edb59d3', 'src/sofia/integration/vm_elf.py': '49e35ffc3cdf3fc970efa9f07585d569eea6693b79e2ae0da6414fd60e51d65b', 'src/sofia/integration/vm_guest_assets.py': 'a4e68891914df402fcf3b5a8e9a0d1ffd6b2a6b61ffcf79eedf02476974759bc', 'src/sofia/integration/vm_initramfs.py': '2a743cf923d971f663d9f60c52ed2a4fafbe2bfcf12c735b04821b9616e43b11', 'src/sofia/integration/vm_limits_r4.py': '2b7f32142b95ec136fb2fb3178e31ac1c0bce4f42af61ace48425b62cc4622e9', 'src/sofia/integration/vm_manager.py': '7b23b3747fb937b1f879c628b7f5d0b07c2e44a77c6e42bebdf0dcb3422e4401', 'src/sofia/integration/vm_offline_r4.py': 'd82235e88ee0608bd43faefc3bf29db23f859e4c0d1056cf8f9a11e1620ccbe6', 'src/sofia/integration/vm_provision_runtime.py': '24c52d0c8610dbc4d5be4db79c01657343d6be352ce99b3277d1e43514559b9e', 'src/sofia/integration/vm_provisioning.py': '16b907287fa1f7adb69797a0fe8d3fa9336c6631559717bac0f3369b5bb7632e', 'src/sofia/integration/vm_provisioning_journal.py': '713e0022ba0de556f88461feb8bfb2cfd76a12d49729ef3aa406104ef683d0c7', 'src/sofia/integration/vm_runtime.py': '9b7092aa7df5447434a27dc9f5bae98f36e782a4ae25ee7e6cac8baa41c887f6', 'src/sofia/integration/vm_systemd_read.py': 'a1e45e402efbb4f13b47218ba2b3ef09b5a8228113179e948d643504b3701d19', 'src/sofia/integration/worker_ipc.py': '18153f6b483293a443348809fe62f9cea6f673786e43e9737fbba7c31e550c85', 'tests/README.md': 'a0036faca299cef530e54b706cc4d032002b1fcb855dbbd8c4ce9f68d42d83fc', 'tests/integration/test_application.py': 'a4a0be125fc3c9aec180029b04525349b59169dc32dc7aec0fd09a14fac4ac55', 'tests/integration/test_development_engine.py': '4e2b2f7e9833afb6cc16bb689ffc89ad0c28dea290281a2817590d9961998ee5', 'tests/integration/test_fence_coordinator.py': '92960f8a07aee7d63d2dec30b974891e49dba8bc918c77a3b7f571802b91fffc', 'tests/integration/test_model_provider.py': '17ee587f54476a032fda4291150e9ee06f9e472a5cd170aa973d564c94d9943a', 'tests/integration/test_security_engine.py': '22bbd74f5ac38145af78c41b32d4c736137fc2e20467e7a702f884f713290982', 'tests/integration/test_sqlite_storage.py': '9bb047feadb3b2e91f72b363313a13d137ebb024b0f0d0dfab9b7147b3feedf2', 'tests/integration/test_system_integration.py': '0f705dfccb82a7521a67a595986020cecb24069a3c3cae3ef9c2e5d92ec78efa', 'tests/integration/test_worker_jobs.py': '3b071371477f777dc085443e6448f3354f790a5b74feac89a1161cbf02c8a3e0', 'tests/offline/r4_model.c': 'e882e843afa8912fe43d88cd422b515906905c7f3260c301a260f97eb2bb3764', 'tests/offline/r5_process.c': 'a6bf00dfc4e31aa4c703d14b8ebdc543dff2882d52a9f85994bf621e9aa0d604', 'tests/offline/r6_process.c': '22efdb32cf82c07635ec1f6d9af6cf191134c5c7e2a3d3c2614c49d6310a1cf0', 'tests/offline/r6_rng.c': '7b45cf04743e90efb7e6f8f50dcb8f87c11a15a8dcc631e4d66cce00a95a85c2', 'tests/security/test_fd_handoff.py': '979091bcf51cbbec64075bd05ef9938c4bdcf35f9dc1ef36233f43b5c57065e4', 'tests/security/test_fence_synchronization.py': '9587125b3f2e6bcaba35cb232852ec0837b009970f968f8e6d883ece3816b080', 'tests/security/test_linux_infrastructure.py': 'ea54c91c4c1f97fe43a976c818165e5ac97cfd32860320f883db5d48f1c0cfe1', 'tests/security/test_live_worker.py': '19a5187174e32cdb0f666e8adf9b2a96ec2baad25d2297bc2acc597b12729e88', 'tests/security/test_mount_inspection.py': 'fec1ff09aca04700e852cbbd0ef8cee4f974eb85a8bbc741e152d3a07b9b9831', 'tests/security/test_r7_assets.py': 'e100057a91d906b2687229b2354fccaa172300d465d9229b756b53e021243b6c', 'tests/security/test_r7_d4.py': '87c56dd32b372171ec54cfea91af755d4d76a2f6eed0b2e9d3a4b7e865fe30e0', 'tests/security/test_r7_d5.py': 'b9cfa3fa91899005cde60e10c90cd80a7076a657d904d4ff320ad136008470d5', 'tests/security/test_r7_d52.py': '8a94f7ef0bab26bfe67ea69fb4f1b1bc227304c6a148c2f19d42e1810f7ad426', 'tests/security/test_r7_d54.py': '7164a27b8e8407b59af88a02af17379c176fb093b77552ec5198a24d1c6cb2c0', 'tests/security/test_r7_d6.py': '1f201849485abc0a82ab021fe831ed264f2bf73953229e645f5a396b4b263b32', 'tests/security/test_r7_generic.py': '2590072c02cb771034994333b0659890c678581bc069b6d36c218b0ff2f57414', 'tests/security/test_r7_trial.py': '095fc425bef63bbaeacff45e00d2e25c848d5a7c7f805a93cd8c958fd832015f', 'tests/security/test_sealed_materialization.py': '24cd53116c95353dcc51500fed1f191f38d813917f6f70f01c6ad9120b32aca0', 'tests/security/test_validation_hardening.py': '8df1ee3888c0733919f7be0c387e1ad4259d08379c32b2df90898ccc91203b72', 'tests/security/test_verified_images.py': 'c3fcd3c8d94fa0ea61a56224ba63fcca84146cd6d6c7482565eb7f60e04df532', 'tests/security/test_vm_abi_r4.py': '5b874133d6349e8f12d01bab18c053a32bf84a3bc368cfa418bb5fbbb123cef1', 'tests/security/test_vm_acceptance.py': 'aafa57b183964fce633d86db7d46e9939f89ab1ddeb8fe9df13f90b24336ecba', 'tests/security/test_vm_boot_review_r4.py': 'beb59bff862aa7508d20ba423c4e22e223c286e6b21434b31ccd01ae8e5958ae', 'tests/security/test_vm_candidate_review.py': 'a46a44074707332452d092bfd8683480a9d647817900c5589077958ec48626b8', 'tests/security/test_vm_dependencies_r4.py': '8974037c2a5ce7682106730900ddd5cbaaaca28ec50db1abff8f250b5e21f611', 'tests/security/test_vm_guest_assets.py': 'dfb41b24f36a8a2f31b97061ea4b02185c447aec7ed93db2519383d32028b4f0', 'tests/security/test_vm_limits_r4.py': '5c22f9836d842f865505ee54bdf0b76cf3035f976acf29bc96f8cf88a21d2313', 'tests/security/test_vm_mount_probe.py': 'c14c0af248d49f58d57d678723d7a51f07b8330af2ba079fa9dd5bbd4339ec28', 'tests/security/test_vm_offline_r4.py': '9ca5a024d43bfe21df6e5b3aca08abbf95a496ac3eb4a23478622942c4a92908', 'tests/security/test_vm_provisioning.py': '3f4447d5b38648f03fa20fbcfee4d533216ea9a654b5c124e08a038ec40c2b9a', 'tests/security/test_vm_r5.py': '129b276ab34efd6bf5d4fd0238f07aa353ae677ea496f8cdc02c3c7bca7c1a8e', 'tests/security/test_vm_r6.py': '64948482d80f3d7f8b97243186c2ecfc961ccdc96c14ee45ac7ee78d0652eee3', 'tests/security/test_vm_review_r6.py': '8c6780232b8b73f1289bf0d138568993f12b26831b17da4326bbf9aa8c61d383', 'tests/security/test_vm_runtime.py': '71ef142fbdcb2a11a909246d5c07a18773f2574af3431146f181c478de1cd366', 'tests/security/test_vm_runtime_provision.py': '3731d4d482bd659eb19854d5f5b205fb9c900fa1efb204c85fd0508e7e3f690a', 'tests/security/test_vm_systemd_read.py': '20d1766c058933df2b77633c2acbddbabad32fc135210013d25078400ba33b28', 'tests/unit/test_application_contracts.py': '29c0c43d6289af03a6a4c8a17c434fa536d70d903451d644325a0139c1d29924', 'tests/unit/test_development_manifest.py': '99fca2394f7e5ea2a008a9c7a073eac399bd1a17e2b652616f451895ee9fb592', 'tests/unit/test_domain.py': 'd05dc22970abe7bfc55427c775b61be04c739657a25958ff59a9f7c268695b40', 'tests/unit/test_integration_protocol.py': '0fd54913f3f3e862195ce2a374b3996cf2d89cd890c0bba97269ad8169db16ec', 'tests/unit/test_model_contracts.py': 'f10b23d705c33b132fefe60e0ad8bab4588b24a8a377e07bdc7d97addc7ab830', 'tests/unit/test_security_rules.py': '54f42ecb28bfdbe3005700d77f6e523c60d5f9d3b644bc058981719f5c2be27a', 'tests/unit/test_validation_architecture.py': '164660b776f6943008ade6501ea6827bf9c77e3d7771b3a7bd5f617151c5840b'}
KERNEL='4516706723de6e49a571deecb8f70c574e1cb86c4ea55e1ccad1537c2c0d5160'
CONFIG='b8f566263d46c3a6b88a2bb32382e22792cd1643839d4a639ba10e3a16713b62'
OLD_CONFIG='df61aeb2a8bb7b4d5ef4f91accf553ad57b9c6ee7ea8081e99853f4f09582cb0'
OLD_KERNEL='bbbb99e8b37df00ae5eb8c065af72b807cfce62873a72c778d56229cdff63e5d'
DELTA={'DST_CACHE','INET_TUNNEL','IPV6_NDISC_NODETYPE','IPV6_SIT','NET_IP_TUNNEL'}


def config_delta(old,new):
    def decode(raw):
        rows={}
        for line in raw.decode('ascii').splitlines():
            match=re.fullmatch(r'CONFIG_(\w+)=(.*)|# CONFIG_(\w+) is not set',line)
            if match:
                key=match[1] or match[3]
                require(key not in rows,'Duplicate '+key)
                rows[key]=match[2] if match[1] else 'n'
        return rows
    a,b=decode(old),decode(new)
    changes={k:[a.get(k,'n'),b.get(k,'n')] for k in a.keys()|b.keys() if a.get(k,'n')!=b.get(k,'n')}
    require(changes=={k:['y','n'] for k in DELTA},'Kernel-Delta '+str(changes))
    for k in ('IPV6','NET','NET_NS','MEMCG','CGROUP_PIDS','CFS_BANDWIDTH','USER_NS'):
        require(b.get(k)=='y',k)
    return changes


def integrate(plan,keep):
    folder=BASE/'r7-nosit.ybmcqzgo'
    r2=BASE/'r7-d62r2.qymfxz15'
    res=json.loads(pinned(r2/'result.json','d2810e4acd7f30068bece7e5104acffe2cc86141edae097bfa22ca38b3a19949',65536))
    e=res['evidence']
    raw=pinned(r2/'serial.bin',e['observed']['serial'],262144)
    require(res['tests_passed'] is False and e['parent_empty'] and e['slice_removed'] and e['pidfd_exit']
            and b'D62 NET count=2 interfaces=lo,sit0 ipv4_routes=0 ipv6_entries=1' in raw,'D6.2-r2')
    old=pinned(BASE/'r7-generic.hor7m_u0/A/kernel.config',OLD_CONFIG,147621)
    for name,pin,size in (('.config',CONFIG,147468),('arch/x86/boot/bzImage',KERNEL,15111168)):
        data=pinned(folder/'A'/name,pin,size)
        require(len(data)==size and data==pinned(folder/'B'/name,pin,size),'A/B '+name)
        if name=='.config':
            changes=config_delta(old,data)
        else:
            require(data[510:512]==b'\x55\xaa' and data[514:518]==b'HdrS' and data[566]&1,'boot header')
            keep['bzImage']=data
    candidate=dict(previous=OLD_KERNEL,kernel=KERNEL,config=CONFIG,size=15111168,
                   release='7.3.8-gentoo-sofia-guest',changes=changes,boot_authorized=False,
                   vm_started=False,worker_enabled=False)
    pin=sha(json.dumps(candidate,sort_keys=True,indent=2).encode()+b'\n')
    pinned(folder/'candidate.json',pin,4096)
    plan['files'].update({'bzImage':KERNEL,'kernel.config':CONFIG})
    plan['kernel_changes']=changes
    require(KERNEL in PEER and OLD_KERNEL not in PEER and '15111168,85110272' in PEER,'peer kernel')
    print('D6.3 A/B und fünf Kconfig-Änderungen bestätigt. SIT aus, IPv6 und NET_NS aktiv.')


SETTLE=b'def _natural_exit(job):\n    """Only allow accounting lag with no tasks or descendant groups."""\n    until = time.monotonic() + 0.250\n    while True:\n        if (job/\'cgroup.procs\').read_text().strip() or (job/\'cgroup.threads\').read_text().strip():\n            return False\n        if any(p.is_dir() for p in job.iterdir()):\n            return False\n        state = [s for s in (job/\'cgroup.events\').read_text().splitlines() if s.startswith(\'populated \')]\n        if state == [\'populated 0\']:\n            return time.monotonic() <= until\n        if state != [\'populated 1\'] or time.monotonic() >= until:\n            return False\n        time.sleep(0.005)\n\n\n'
TESTS=b"import tempfile\nimport unittest\nfrom pathlib import Path\nfrom unittest.mock import patch\nfrom sofia.infrastructure.linux import sandbox as sb\n\n\nclass ExitTests(unittest.TestCase):\n    def setUp(self):\n        tmp=tempfile.TemporaryDirectory()\n        self.addCleanup(tmp.cleanup)\n        self.p=Path(tmp.name)\n        for k in ('cgroup.procs','cgroup.threads'):\n            (self.p/k).write_text('')\n        self.events=self.p/'cgroup.events'\n        self.events.write_text('populated 1\\n')\n\n    def test_accounting_lag(self):\n        with patch.object(sb.time,'sleep',side_effect=lambda n:self.events.write_text('populated 0\\n')):\n            self.assertTrue(sb._natural_exit(self.p))\n\n    def test_still_populated(self):\n        with patch.object(sb.time,'monotonic',side_effect=[1,1.3]):\n            self.assertFalse(sb._natural_exit(self.p))\n\n    def test_remaining_tasks(self):\n        for k in ('cgroup.procs','cgroup.threads'):\n            (self.p/k).write_text('123\\n')\n            self.assertFalse(sb._natural_exit(self.p))\n            (self.p/k).write_text('')\n\n    def test_nested_group(self):\n        (self.p/'child').mkdir()\n        self.assertFalse(sb._natural_exit(self.p))\n\n    def test_bad_state(self):\n        for state in ('','populated 1\\npopulated 0','populated 2'):\n            self.events.write_text(state)\n            self.assertFalse(sb._natural_exit(self.p))\n\n    def test_already_empty(self):\n        self.events.write_text('populated 0\\nfrozen 0\\n')\n        self.assertTrue(sb._natural_exit(self.p))\n"

SB='src/sofia/infrastructure/linux/sandbox.py'
def revised(raw):
    require(sha(raw)==SOURCES[SB],'sandbox drift')
    old=b"if observation.status == 'pass' and not _empty(job):"
    require(raw.count(old)==1,'exit anchor')
    raw=raw.replace(old,old.replace(b'_empty',b'_natural_exit')).replace(b'def _kill_and_confirm(job):',SETTLE+b'def _kill_and_confirm(job):')
    compile(raw,SB,'exec')
    return raw

def previous63():
    folder=BASE/'r7-d63._bxs44fc'
    r=json.loads(pinned(folder/'result.json','54126cc5b2d0fd7aa83a3c4882a132a94f7520f18c887a39a7d053692cb4e66e',65536))
    e=r['evidence']
    raw=pinned(folder/'serial.bin',e['observed']['serial'],262144)
    require(not r['tests_passed'] and r['kernel']==KERNEL and e['parent_empty'] and e['slice_removed'] and e['pidfd_exit'],'prior run')
    marker=('D62 cpu '+r['nonce']+chr(10)).encode()
    require(('D62 DIAG cpu unclassified 41 '+sha(marker)).encode() in raw,'CPU marker')
    print('D6.3 CPU-Marker und Host-Bereinigung bestätigt.')

def regression(folder):
    root=BASE/'r7-d6-r1.3Fd8YQke/src'
    for name,pin in REG_FILES.items():
        dest=folder/name
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(pinned(root/name,pin,16*1024**2))
    import shutil
    from sofia.integration.vm_boot_review_r4 import source_layer
    reference=folder.parent/'r4-reference'
    for name in ('src','deployment'):
        shutil.copytree(folder/name,reference/name)
    old,count=source_layer(reference)
    require(count==101 and sha(old)=='3460cf93873594309109562ebac781efb416237eb7ac56f228cb3c10ac444854','r4 overlay')
    (folder/SB).write_bytes(revised((folder/SB).read_bytes()))
    layer,n=source_layer(folder)
    require(n==count and sha(layer)=='5c8ffe3a84c1320bbbad3d7fabe85f78e63b75bb9e419592af82dd43f48aa99c','D6.3 overlay')
    print('r4 und D6.3 getrennt geprüft',sha(old),sha(layer),flush=True)
    test=folder/'tests/security/test_vm_boot_review_r4.py'
    raw=test.read_text()
    anchor='layer,count=m.source_layer(ROOT)'
    require(raw.count(anchor)==1,'historical test anchor')
    raw=raw.replace(anchor,'layer,count=m.source_layer(ROOT.parent/"r4-reference")')
    raw+="""
    def test_d63_overlay(self):
        layer,count=m.source_layer(ROOT)
        self.assertEqual(count,101)
        self.assertEqual(sha256(layer).hexdigest(),"5c8ffe3a84c1320bbbad3d7fabe85f78e63b75bb9e419592af82dd43f48aa99c")
"""
    test.write_text(raw)
    (folder/'tests/security/test_r7_exit.py').write_bytes(TESTS)
    env=dict(PATH='/usr/bin:/bin',HOME=str(Path.home()),LC_ALL='C',TZ='UTC',
             PYTHONDONTWRITEBYTECODE='1')
    cp=subprocess.run([sys.executable,'-B','-m','pytest','-q','-p','no:cacheprovider'],
            cwd=folder,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=240)
    out=cp.stdout.decode('utf-8','replace').strip()
    if cp.returncode or not re.fullmatch(r'2106 passed, 19 skipped(, 6 subtests passed)? in [0-9.]+s( \([0-9:]+\))?',out.split('\n')[-1]):
        print(out[-2600:])
        raise ValueError('Regression D6-r1')
    print(out.split('\n')[-1])
    return sha(cp.stdout)


def diagnose(row):
    if not row.get('readback'):return 'Limit nicht bestätigt'
    if not row.get('empty') or not row.get('removed'):return 'Bereinigung unvollständig'
    if row.get('marker') and row.get('code') is None and row.get('status')=='error':return 'Prozessende nicht bestätigt'
    if not row.get('marker'):return 'Marker fehlt, NET und DIAG prüfen'
    if row['case']=='cpu' and not row['throttle']:return 'Keine CPU-Drosselung gemessen'
    if row['case']=='tasks' and not row['pids']:return 'Kein pids.max Ereignis'
    if row['case']=='memory' and not row['oom']:return 'Kein OOM-Kill beobachtet'
    return 'Status, Exitcode oder Zeitgrenze prüfen'


def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
            os.getuid()==os.geteuid()!=0 and len(sys.argv)==2 and sys.argv[1] in ('--check','--run-once'),
            'python3.14 -ISB sofia-r7-d63-r2.py --check oder --run-once')
    os.umask(0o077)
    require(not os.path.lexists(MARKER),'D6.3 bereits reserviert, kein erneuter Start')
    plan,keep=preflight()
    with tempfile.TemporaryDirectory(dir=BASE,prefix='r7-src62.') as folder:
        q=load_d6(Path(folder))
        prior(q,keep['initramfs.cpio'])
        prior_trial(q)
        prior_failure()
        confirm_r1()
        previous63()
        integrate(plan,keep)
        plan['regression_log_sha256']=regression(Path(folder)/'regression')
        print('D6.1 bestätigt. Testprofil: CPU, Netz, Tasks, Timeout, Speicher, Bereinigung.')
        live=sys.argv[1]=='--run-once'
        if live:
            require(sys.stdin.isatty() and sys.stdout.isatty(),'Terminal erforderlich')
            subprocess.run(['/usr/bin/sudo','-v'],check=True)
        nonce=secrets.token_hex(16) if live else '0'*32
        arm(q,plan,keep,nonce,int(time.time())+300 if live else 0)
        selftest()
        require(KERNEL in PEER and '15111168,'+str(len(keep['initramfs.cpio'])) in PEER,'armed peer')
        if not live:
            print('D6.3-r2 CHECK OK. Nur Simulation, keine VM.')
            return
        out=Path(tempfile.mkdtemp(prefix='r7-d63r1.',dir=BASE))
        print('Bericht',out,flush=True)
        with sealed('r7-kernel',keep['bzImage']) as a,sealed('r7-tests',keep['initramfs.cpio']) as b:
            evidence=handoff(a,b,out,plan)
        obs=evidence['observed']
        serial=(out/'serial.bin').read_bytes()
        for line in serial.splitlines():
            if line.startswith((b'R7 ',b'D52 ',b'D54 ',b'D62 ')):print(repr(line[:512]))
            if line.startswith(b'D62 METRIC '):
                row=json.loads(line[11:])
                if not valid_metric(row,row['case']):print('D6.3 Diagnose:',diagnose(row))
        ok=(obs['returncode']==0 and obs['diagnostic'] is True and verdict(serial)
            and evidence['elapsed_seconds']<180 and evidence['slice_removed'] and evidence['parent_empty']
            and evidence['pidfd_exit'] and int(time.time())<plan['expires'])
        report=dict(kernel=KERNEL,config=CONFIG,evidence=evidence,base_plan_sha256=PLAN_HASH,trial_sha256=plan['files']['initramfs.cpio'],
                    nonce=nonce,tests_passed=ok,production_enabled=False,
                    independent_review=False,firmware_verified=False)
        print('QEMU-Exit',obs['returncode'],'Dauer',round(evidence['elapsed_seconds'],2),'s')
        print('result.json',save(out/'result.json',report))
        if not ok:sys.exit('D6.3 nicht bestätigt. Kein automatischer Neustart.')
        print('D6.3-r2 OK. Vier Prüfaufträge, VM beendet, kein Produktivbetrieb.')


if __name__=='__main__':
    main()
