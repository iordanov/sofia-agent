#define _GNU_SOURCE
#include "supervise.h"
#include <cpuid.h>
#include <grp.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

static int cpu_check(void) {
    cpu_set_t original,one;
    if (sched_getaffinity(0,sizeof original,&original) || CPU_COUNT(&original)!=2) return -1;
    unsigned first=0;
    for (int cpu=0;cpu<2;cpu++) {
        CPU_ZERO(&one);
        CPU_SET(cpu,&one);
        if (!CPU_ISSET(cpu,&original) || sched_setaffinity(0,sizeof one,&one) ||
            sched_getcpu()!=cpu) return -1;
        unsigned a,b,c,d,x,y,z,unused;
        if (!__get_cpuid_count(1,0,&a,&b,&c,&d) ||
            !__get_cpuid_count(7,0,&a,&x,&b,&unused) ||
            !__get_cpuid_count(0x80000001u,0,&a,&b,&y,&z)) return -1;
        dprintf(1,"R5 CPU %d %08x %08x %08x %08x %08x\n",cpu,d,c,x,z,y);
        if (c!=0x80002001u || x || z!=0x2193fbfdu ||
            !((d==0x078bfbfdu && y==5) || (d==0x178bfbfdu && y==7)) ||
            (cpu && first!=d)) return -1;
        first=d;
    }
    return sched_setaffinity(0,sizeof original,&original);
}
static void diagnostic(int fd,unsigned id) {
    char *terms[]={"dumb","vt100","linux","xterm","xterm-256color"};
    if (id>=5 || setgroups(0,NULL) || setresgid(65534,65534,65534) ||
        setresuid(65534,65534,65534) || getgroups(0,NULL)!=0 ||
        getuid()!=65534 || geteuid()!=65534 || getgid()!=65534 || getegid()!=65534 ||
        bound(RLIMIT_NPROC,1)) _exit(120);
    if (dup2(fd,3)!=3 || fcntl(3,F_SETFD,0) || close_range(4,~0U,0)) _exit(121);
    char *argv[]={"/usr/bin/python3","-I","-S","-B","/r5/probe.py",terms[id],NULL};
    char *env[]={"LC_ALL=C","TZ=UTC","HOME=/","TERMINFO=/usr/lib/terminfo",
                 "LD_BIND_NOW=1",NULL};
    dprintf(1,"R6 EXEC probe=%u cpu_limit_s=8 wall_limit_ms=10000\n",id);
    execve(argv[0],argv,env);
    dprintf(1,"R6 EXEC ERROR errno=%d\n",errno);
    _exit(122);
}
#include <sys/random.h>
static void rng_child(int fd,unsigned id) {
    unsigned char buf[32], tag=(unsigned char)id;
    ssize_t n;
    do { n=getrandom(buf,sizeof buf,GRND_NONBLOCK); } while (n<0 && errno==EINTR);
    if (n<0 && errno==EAGAIN) {
        dprintf(1,"R6 RNG WAIT\n");
        do { n=getrandom(buf,sizeof buf,0); } while (n<0 && errno==EINTR);
    }
    if (n!=(ssize_t)sizeof buf) {
        dprintf(1,"R6 RNG ERROR %d\n",n<0?errno:0);
        _exit(126);
    }
    _exit(write(fd,&tag,1)==1?0:127);
}
static int rng_gate(void) {
    int64_t t=millis();
    if (t<0) return 1;
    enum outcome status=supervise(rng_child,254,t+45000,1000);
    if (status!=OK) {
        dprintf(1,"R6 RNG FAILED %d\n",status);
        return 1;
    }
    dprintf(1,"R6 RNG READY\n");
    return 0;
}
static int run(void) {
    int64_t start=millis();
    if (start<0 || cpu_check()) return 1;
    if (rng_gate()) return 4;
    start=millis();
    if (start<0) return 4;
    int failed=0;
    for (unsigned i=0;i<5;i++) {
        int64_t now=millis();
        if (now<0 || now+10000>start+60000) return 2;
        enum outcome state=supervise(diagnostic,i,now+10000,1000);
        dprintf(1,"R5 PROBE %u %d\n",i,state);
        int status;
        if (waitpid(-1,&status,WNOHANG)!=-1 || errno!=ECHILD) return 3;
        if (state!=OK && state!=BAD_EXIT) return 3;
        if (state==BAD_EXIT) failed=1;
    }
    return failed?3:0;
}
int main(int argc,char **argv) {
    struct stat console;
    if (getpid()!=1 || getuid()!=0 || geteuid()!=0 || argc!=2 ||
        strcmp(argv[1],"sofia-r5-diagnostic") || fstat(1,&console) ||
        !S_ISCHR(console.st_mode) || console.st_rdev!=makedev(5,1)) return 125;
    if (signal(SIGCHLD,SIG_DFL)==SIG_ERR) return 125;
    int result=run();
    dprintf(1,"R5 DIAGNOSTIC END %d\n",result);
    /* Terminal state. Only the independent host owner may end the VM. */
    for (;;) {
        while (waitpid(-1,NULL,WNOHANG)>0) {}
        sleep(1);
    }
}
