#define _GNU_SOURCE
#include "../../deployment/gentoo/r5/supervise.h"
#include <stdio.h>
#include <sys/mman.h>
#include <string.h>
#include <stdlib.h>

static int limits_ok(void) {
    const int keys[]={RLIMIT_CORE,RLIMIT_FSIZE,RLIMIT_NOFILE,RLIMIT_AS,RLIMIT_CPU};
    const rlim_t vals[]={0,0,64,512UL*1024*1024,8};
    for (unsigned i=0;i<5;i++) {
        struct rlimit lim;
        if (getrlimit(keys[i],&lim) || lim.rlim_cur>vals[i] || lim.rlim_max!=lim.rlim_cur) return 0;
    }
    return prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1;
}
static void synthetic(int fd,unsigned id) {
    unsigned char msg[2]={(unsigned char)id,0};
    if (!limits_ok()) _exit(80);
    switch (id) {
    case 0: break;
    case 1: _exit(0);
    case 2: _exit(9);
    case 3: msg[0]++; break;
    case 4: if (write(fd,msg,2)!=2) _exit(8); _exit(0);
    case 5: raise(SIGTERM); _exit(8);
    case 6: for (;;) pause();
    case 7: signal(SIGTERM,SIG_IGN); for (;;) pause();
    case 8:
        if (mmap(NULL,513UL*1024*1024,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0)!=MAP_FAILED ||
            errno!=ENOMEM) _exit(8);
        break;
    case 9:
        for (int i=0;i<65;i++) {
            if (dup(fd)<0) { if (errno==EMFILE) goto full; _exit(8); }
        }
        _exit(8);
    full:
        break;
    }
    _exit(write(fd,msg,1)==1?0:8);
}
int main(void) {
    if (!getuid() || !geteuid() || signal(SIGCHLD,SIG_DFL)==SIG_ERR) return 125;
    const enum outcome expected[]={OK,BAD_REPORT,BAD_EXIT,BAD_REPORT,BAD_REPORT,
                                   BAD_EXIT,TIMED_OUT,TIMED_OUT,OK,OK};
    for (unsigned i=0;i<sizeof expected/sizeof expected[0];i++) {
        int64_t end=millis()+((i==6 || i==7)?200:3000);
        enum outcome state=supervise(synthetic,i,end,100);
        if (state!=expected[i] || waitpid(-1,NULL,WNOHANG)!=-1 || errno!=ECHILD) {
            fprintf(stderr,"case %u unexpected state %d\n",i,state);return 1;
        }
    }
    puts("10/10 host child cases OK (exit, report, timeout, reaping, rlimits)");
    return 0;
}
