/* Compile the unchanged guest RNG gate against a deterministic test double.
   Never call guest main, start Python, mount a filesystem or open devices. */
#define _GNU_SOURCE
#include <sys/random.h>
#include <errno.h>
#include <unistd.h>
static int scenario, calls;
static ssize_t test_random(void *dst, size_t length, unsigned flags) {
    (void)dst;
    ++calls;
    if (length != 32 || (calls == 1 && flags != GRND_NONBLOCK)) _exit(80);
    if (scenario == 1 && calls == 1) {errno=EAGAIN; return -1;}
    if (scenario == 1 && (calls != 2 || flags != 0)) _exit(81);
    if (scenario == 2) {errno=ENOSYS; return -1;}
    if (scenario == 3) return 31;
    if (scenario == 4 && calls == 1) {errno=EINTR; return -1;}
    if (scenario == 5) sleep(5);
    return 32;
}
#define getrandom test_random
#define main unused_guest_main
#include "../../deployment/gentoo/r6/init.c"
#undef main
int main(void) {
    if (!getuid() || !geteuid()) return 125;
    for (scenario=0; scenario<5; ++scenario) {
        int failure = scenario==2 || scenario==3;
        if (!!rng_gate()!=failure) return 1;
    }
    if (supervise(rng_child,254,millis()+300,200)!=TIMED_OUT) return 2;
    puts("6/6 RNG cases OK");
    return 0;
}
