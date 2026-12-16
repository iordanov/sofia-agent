#define _GNU_SOURCE
#include <cpuid.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define CG "/sys/fs/cgroup"
#define W CG "/sofia-worker"
#define L W "/launcher"
#define SAFE (MS_NOSUID|MS_NOEXEC|MS_NODEV)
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
        dprintf(1,"R7 CPU %d %08x %08x %08x %08x %08x\n",cpu,d,c,x,z,y);
        if (c!=0x80002001u || x || z!=0x2193fbfdu ||
            !((d==0x078bfbfdu && y==5) || (d==0x178bfbfdu && y==7)) ||
            (cpu && first!=d)) return -1;
        first=d;
    }
    return sched_setaffinity(0,sizeof original,&original);
}

static int put(const char *p,const char *s) {
    int fd=open(p,O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0) return -1;
    ssize_t n=write(fd,s,strlen(s));
    return close(fd) || n!=(ssize_t)strlen(s);
}
/* Only PID 1 in the pinned diagnostic guest reaches this point. */
static int protect_root(void) {
    struct stat s;
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0) return 111;
    int rc=112;
    if(fstat(fd,&s) || !S_ISDIR(s.st_mode) || s.st_uid || s.st_gid) goto done;
    mode_t mode=s.st_mode&07777;
    if(mode==01777) {
        if(fchmod(fd,0755)) {rc=113;goto done;}
    } else if(mode!=0755) goto done;
    rc=114;
    if(fstat(fd,&s) || !S_ISDIR(s.st_mode) || s.st_uid || s.st_gid ||
       (s.st_mode&07777)!=0755) goto done;
    rc=0;
done:
    if(close(fd)) return 115;
    return rc;
}
static int setup(void) {
    if(mount("proc","/proc","proc",SAFE,NULL) ||
       mount("sysfs","/sys","sysfs",SAFE,NULL) ||
       mount("devtmpfs","/dev","devtmpfs",MS_NOSUID|MS_NOEXEC,"mode=0755") ||
       mount("tmpfs","/run","tmpfs",SAFE,"size=1m,mode=0755") ||
       mount("cgroup2",CG,"cgroup2",SAFE,NULL)) return 1;
    if(put(CG "/cgroup.subtree_control","+cpu +memory +pids") ||
       mkdir(CG "/sofia-agent",0755) || mkdir(W,0755) ||
       put(W "/cgroup.subtree_control","+cpu +memory +pids") ||
       mkdir(L,0755)) return 2;
    const char *files[]={W "/cgroup.procs",W "/cgroup.threads",W "/cgroup.subtree_control",W};
    for(size_t i=0;i<sizeof files/sizeof files[0];i++)
        if(chown(files[i],65534,65534)) return 3;
    return 0;
}
static void child(void) {
    if(put(L "/cgroup.procs","0") || setgroups(0,NULL) ||
       setresgid(65534,65534,65534) || setresuid(65534,65534,65534) ||
       getuid()!=65534 || geteuid()!=65534 || getgid()!=65534 ||
       getegid()!=65534 || getgroups(0,NULL)!=0 ||
       prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) || close_range(3,~0U,0)) _exit(120);
    char *args[]={"/usr/bin/python3","-ISB","/opt/sofia/r7/gate.py",NULL};
    char *env[]={"LC_ALL=C","TZ=UTC","HOME=/","LD_BIND_NOW=1",NULL};
    execve(args[0],args,env);
    _exit(121);
}
static int empty(void) {
    char buf[256]={0};
    int fd=open(W "/cgroup.events",O_RDONLY|O_CLOEXEC);
    if(fd<0) return 0;
    ssize_t n=read(fd,buf,sizeof buf-1);
    close(fd);
    return n>0 && (!strncmp(buf,"populated 0\n",12) || strstr(buf,"\npopulated 0\n")!=NULL);
}
static int once(void) {
    struct timespec start,now,delay={0,20000000};
    int status=0,rc=124,reaped=0;
    if(clock_gettime(CLOCK_MONOTONIC,&start)) return 122;
    pid_t pid=fork();
    if(pid<0) return 123;
    if(!pid) child();
    for(;;) {
        pid_t got=waitpid(pid,&status,WNOHANG);
        if(got==pid) {
            reaped=1;
            rc=WIFEXITED(status)?WEXITSTATUS(status):126;
            break;
        }
        if((got<0 && errno!=EINTR) || clock_gettime(CLOCK_MONOTONIC,&now) ||
           now.tv_sec-start.tv_sec>=60) break;
        nanosleep(&delay,NULL);
    }
    if(!reaped) (void)kill(pid,SIGKILL);
    if(put(W "/cgroup.kill","1")) return 127;
    for(int i=0;i<100;i++) {
        pid_t got;
        do { got=waitpid(-1,&status,WNOHANG); } while(got>0);
        if(got<0 && errno==ECHILD && empty()) return rc;
        nanosleep(&delay,NULL);
    }
    return 127;
}
int main(int argc,char **argv) {
    struct stat s;
    if(getpid()!=1 || getuid()!=0 || geteuid()!=0 || fstat(1,&s) ||
       !S_ISCHR(s.st_mode) || s.st_rdev!=makedev(5,1)) return 125;
    umask(022);
    int rc=125;
    if(argc==2 && !strcmp(argv[1],"sofia-r7-d4") && signal(SIGCHLD,SIG_DFL)!=SIG_ERR) {
        rc=cpu_check()?110:protect_root();
        if(!rc) {
            dprintf(1,"D54 ROOT 0755 OK\n");
            rc=setup();
        }
        if(!rc) rc=once();
    }
    dprintf(1,"R7 D4 END %d\n",rc);
    if(reboot(RB_POWER_OFF)) dprintf(1,"R7 D4 POWER_OFF FAILED %d\n",errno);
    for(;;) pause();
}
