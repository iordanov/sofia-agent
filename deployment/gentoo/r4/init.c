/* Compile-only PID 1 design. No mounts, exec, shell or success marker.
 * Excluded from the v4 archive. Never install on a host. */
#include <cpuid.h>
#include <stdint.h>
#include <unistd.h>
#include "lifecycle.h"
_Static_assert(TERM_COUNT == 5, "unexpected terminal profile");

struct sample { uint32_t eax, ebx, ecx, edx; };

/* Separate draft for later guest measurements. No call from PID 1. */
int sample_cpu(struct sample out[3])
{
    const unsigned int leaves[] = {1, 7, 0x80000001u};
    if (!out) return -1;
    for (unsigned int i = 0; i < 3; i++) {
        struct sample *s = &out[i];
        if (!__get_cpuid_count(leaves[i], 0, &s->eax, &s->ebx, &s->ecx, &s->edx))
            return -1;
    }
    return 0;
}

int main(void)
{
    static const char closed[] = "SOFIA_R4_PREPARATION_ONLY\n";
    if (getpid() != 1 || getuid() != 0 || geteuid() != 0) return 125;
    if (write(STDOUT_FILENO, closed, sizeof closed - 1) < 0) return 125;
    return 125;
}
