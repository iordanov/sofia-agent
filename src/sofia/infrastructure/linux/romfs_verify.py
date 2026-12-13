"""Independent bounded parser for Sofia's ROMFS subset. Never mounts or executes.

The parser walks directory links, checks all bytes (including unused padding),
checks every name, type, effective read-only mode, size and digest against the
original sealed manifest, and rejects hidden/unreachable data. Only the two
canonical directory links '.' and '..' are permitted; no other hard links.
"""
import fcntl
import hashlib
import os
import re
import stat
import struct
from .filesystem import IsolationError
from .sealed_tree import SealedTree, _SEALS, MAX_TOTAL, MAX_ENTRIES, MAX_FILE, MAX_DEPTH


def verify_romfs(fd, tree, expected_sha256):
    if (type(fd) is not int or type(tree) is not SealedTree or type(expected_sha256) is not str or
            not re.fullmatch('[0-9a-f]{64}',expected_sha256)):
        raise IsolationError('Exact image verification input required')
    def reject():
        raise IsolationError('ROMFS image verification failed')
    try:
        st=os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_mode&0o111 or
                fcntl.fcntl(fd,fcntl.F_GET_SEALS)&_SEALS!=_SEALS or
                not 1024<=st.st_size<=MAX_TOTAL+MAX_ENTRIES*512+4096 or st.st_size%1024):
            reject()
        total=st.st_size
        def read(off,n):
            if off<0 or n<0 or off+n>total:
                reject()
            b=os.pread(fd,n,off)
            if len(b)!=n:
                reject()
            return b
        def zero(off,n):
            if any(read(off,n)):
                reject()
        def words(data):
            if len(data)%4:
                reject()
            return sum(int.from_bytes(data[i:i+4],'big') for i in range(0,len(data),4))&0xffffffff
        head=read(0,32)
        full=int.from_bytes(head[8:12],'big')
        if (head[:8]!=b'-rom1fs-' or head[16:]!=b'sofia-offline\0\0\0' or full<96 or full%16 or
                (full+1023)//1024*1024!=total or words(read(0,min(full,512)))):
            reject()
        zero(full,total-full)
        expected={e.path:e for e in tree.entries}
        if tree.root_mode!=0o555 or len(expected)!=len(tree.entries):
            reject()
        seen=set(); cursor=32; count=0; payload=0
        def record(at):
            nonlocal cursor,count
            # Canonical sequential layout; links cannot overlap, cycle or skip hidden bytes.
            if at!=cursor or at%16 or at+32>full:
                reject()
            count+=1
            if count>3*MAX_ENTRIES+3:
                reject()
            next_type,spec,size,_=struct.unpack('>IIII',read(at,16))
            name_bytes=read(at+16,min(128,full-at-16))
            end=name_bytes.find(b'\0')
            if end<1 or end>127:
                reject()
            try:
                name=name_bytes[:end].decode('ascii')
            except UnicodeError:
                reject()
            if name not in ('.','..') and not re.fullmatch('[A-Za-z0-9_+-][A-Za-z0-9_+.-]{0,126}',name):
                reject()
            start=at+16+((end+1+15)//16)*16
            if start>full or size>MAX_FILE or start+size>full or words(read(at,start-at)):
                reject()
            zero(at+16+end,start-at-16-end)
            cursor=start+((size+15)//16)*16
            if cursor>full:
                reject()
            zero(start+size,cursor-start-size)
            nxt=next_type&~15; kind=next_type&15
            if nxt and (nxt<cursor or nxt>=full):
                reject()
            return name,kind,spec,size,nxt,start
        def link(at,name,target):
            n,k,s,z,nxt,_=record(at)
            if n!=name or k!=0 or s!=target or z:
                reject()
            return nxt
        def directory(node,parent,prefix,first,depth):
            nonlocal payload
            if depth>MAX_DEPTH:
                reject()
            # Root is its own '.' entry; other directories have explicit dot links.
            if prefix:
                first=link(first,'.',node)
            first=link(first,'..',parent)
            last=''
            while first:
                at=first
                name,kind,spec,size,nxt,start=record(at)
                if name in ('.','..') or name<=last:
                    reject()
                last=name
                path=prefix+'/'+name if prefix else name
                e=expected.get(path)
                if e is None or path in seen:
                    reject()
                seen.add(path)
                if kind==9:
                    if e.size is not None or e.mode!=0o555 or size or spec!=cursor:
                        reject()
                    directory(at,node,path,spec,depth+1)
                elif kind in (2,10):
                    if e.size!=size or e.mode!=(0o555 if kind==10 else 0o444) or spec:
                        reject()
                    h=hashlib.sha256()
                    for pos in range(0,size,65536):
                        h.update(read(start+pos,min(65536,size-pos)))
                    if h.hexdigest()!=e.sha256:
                        reject()
                    payload+=size
                    if payload>MAX_TOTAL:
                        reject()
                else:
                    reject()
                first=nxt
        n,k,s,z,nxt,_=record(32)
        if (n,k,s,z)!=('.',9,32,0):
            reject()
        directory(32,32,'',nxt,0)
        if seen!=set(expected) or cursor!=full:
            reject()
        sha=hashlib.sha256()
        for offset in range(0,total,65536):
            sha.update(read(offset,min(65536,total-offset)))
        if sha.hexdigest()!=expected_sha256:
            reject()
        return {'format':'sofia-romfs-v1','sha256':expected_sha256,'bytes':total,
                'tree_manifest':tree.digest,'entries':len(seen),'payload_bytes':payload,
                'sealed':True,'mount_verified_live':False,'execution_enabled':False}
    except (OSError,AttributeError,struct.error,OverflowError,RecursionError):
        raise IsolationError('ROMFS image unavailable or invalid') from None
