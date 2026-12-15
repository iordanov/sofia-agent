#include <stdio.h>
/* Single owned child, no PID taken from input. Caller keeps SIGCHLD at default. */
#ifndef SOFIA_SUPERVISE_H
#define SOFIA_SUPERVISE_H
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum outcome { OK, BAD_EXIT, BAD_REPORT, TIMED_OUT, UNRESOLVED, INTERNAL };
static int64_t millis(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts)) return -1;
    return (int64_t)ts.tv_sec*1000 + ts.tv_nsec/1000000;
}
static int bound(int resource, rlim_t cap) {
    struct rlimit lim;
    if (getrlimit(resource,&lim)) return -1;
    if (lim.rlim_cur < cap) cap=lim.rlim_cur;
    lim.rlim_max=lim.rlim_cur=cap;
    return setrlimit(resource,&lim);
}
static int restrict_child(void) {
    return prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) || bound(RLIMIT_CORE,0) ||
        bound(RLIMIT_FSIZE,0) || bound(RLIMIT_NOFILE,64) ||
        bound(RLIMIT_AS,512UL*1024*1024) || bound(RLIMIT_CPU,8);
}
static int collect(pid_t pid, int *status, int64_t until) {
    for (;;) {
        struct rusage usage={0};
        pid_t got=wait4(pid,status,WNOHANG,&usage);
        if (got==pid) {
            long user=usage.ru_utime.tv_sec*1000000L+usage.ru_utime.tv_usec;
            long sys=usage.ru_stime.tv_sec*1000000L+usage.ru_stime.tv_usec;
            dprintf(1,"R6 STATUS exit=%d signal=%d user_us=%ld sys_us=%ld cpu_us=%ld rss_kib=%ld\n",
                    WIFEXITED(*status)?WEXITSTATUS(*status):-1,
                    WIFSIGNALED(*status)?WTERMSIG(*status):0,user,sys,user+sys,usage.ru_maxrss);
        }
        if (got==pid) return 1;
        if (got<0 && errno!=EINTR) return -1;
        int64_t now=millis();
        if (now<0 || now>=until) return 0;
        struct timespec nap={0,5000000};
        nanosleep(&nap,NULL);
    }
}
static enum outcome supervise(void (*child)(int,unsigned),unsigned id,
                              int64_t deadline,int grace) {
    int fd[2],status;
    int64_t start=millis();
    if (start<0 || deadline<=start || grace<1 || grace>1000 ||
        pipe2(fd,O_CLOEXEC|O_NONBLOCK)) return INTERNAL;
    pid_t pid=fork();
    if (!pid) {
        close(fd[0]);
        if (restrict_child()) _exit(124);
        child(fd[1],id);
        _exit(125);
    }
    close(fd[1]);
    if (pid<0) {close(fd[0]); return INTERNAL;}
    int got=collect(pid,&status,deadline);
    if (got!=1) {
        close(fd[0]);
        if (got<0) return UNRESOLVED;
        const int sigs[]={SIGTERM,SIGKILL};
        for (int i=0;i<2;i++) {
            if (kill(pid,sigs[i]) && errno!=ESRCH) return UNRESOLVED;
            got=collect(pid,&status,millis()+grace);
            if (got==1) return TIMED_OUT;
            if (got<0) return UNRESOLVED;
        }
        return UNRESOLVED;
    }
    int64_t now=millis();
    unsigned char msg[2];
    ssize_t n=read(fd[0],msg,sizeof msg);
    int exact=n==1 && msg[0]==id && read(fd[0],msg,1)==0;
    close(fd[0]);
    if (now<0 || now>=deadline) return TIMED_OUT;
    if (!WIFEXITED(status) || WEXITSTATUS(status)) return BAD_EXIT;
    return exact ? OK : BAD_REPORT;
}
#endif
