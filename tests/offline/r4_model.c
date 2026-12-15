/* Host-only unit tests. Do not link the guest init or any guest object. */
#include <assert.h>
#include <stdio.h>
#include "../../deployment/gentoo/r4/lifecycle.h"
_Static_assert(TOTAL_MS == 60000, "D5 guest budget mismatch");
_Static_assert(CHILD_MS == 10000 && GRACE_MS == 1000, "D2 timing mismatch");
#ifdef NDEBUG
#error "Assertions required"
#endif
static struct observation obs(enum event type, uint32_t ms)
{
    return (struct observation){type, ms, 42, 65534, 65534, 0, 0};
}
static struct lifecycle started(void)
{
    struct lifecycle s = {0};
    advance_model(&s, obs(CHILD, 0));
    assert(s.phase == CREDENTIALS);
    return s;
}
int main(void)
{
    struct lifecycle s = {0};
    for (unsigned i = 0; i < TERM_COUNT; i++) {
        const enum event seq[] = {CHILD, DROP_CONFIRMED, REPORT_OK, REAP_OK};
        for (unsigned j = 0; j < 4; j++) {
            struct observation e = obs(seq[j], i*100+j);
            e.terminal = i;
            e.pid += i;
            advance_model(&s, e);
        }
        assert(!s.pid && s.completed == i+1);
    }
    assert(s.phase == COMPLETE);
    advance_model(&s, obs(CHILD, 900));
    assert(s.phase == COMPLETE && !s.pid);
    for (int i = 0; i < 7; i++) {
        s = started();
        struct observation e = obs(DROP_CONFIRMED, 1);
        switch (i) {
        case 0: e.uid = 0; break;
        case 1: e.gid = 0; break;
        case 2: e.groups = 1; break;
        case 3: e.pid++; break;
        case 4: e.terminal++; break;
        case 5: e.type = REPORT_OK; break;
        case 6: e.type = CHILD; break;
        }
        advance_model(&s, e);
        assert(s.phase == TERM_PENDING && s.pid == 42);
        advance_model(&s, obs(REAP_OK, 2));
        assert(s.phase == FAILED && !s.pid);
    }
    s = started();
    advance_model(&s, obs(TICK, 9999));
    assert(s.phase == CREDENTIALS);
    advance_model(&s, obs(TICK, 10000));
    assert(s.phase == TERM_PENDING);
    advance_model(&s, obs(CANCEL, 10999));
    advance_model(&s, obs(TICK, 11000));
    assert(s.phase == KILL_PENDING);
    advance_model(&s, obs(TICK, 12000));
    assert(s.phase == UNRESOLVED && s.pid == 42);
    advance_model(&s, obs(REAP_OK, 12001));
    assert(s.phase == UNRESOLVED);
    s = started();
    advance_model(&s, obs(DROP_CONFIRMED, 5));
    advance_model(&s, obs(REPORT_OK, 4));
    assert(s.phase == UNRESOLVED);
    s = started();
    advance_model(&s, obs(TICK, TOTAL_MS));
    assert(s.phase == UNRESOLVED);
    s = started();
    advance_model(&s, obs(REAP_OK, 1));
    assert(s.phase == FAILED);
    for (int i = 0; i < 3; i++) {
        s = started();
        advance_model(&s, obs(DROP_CONFIRMED, 1));
        advance_model(&s, obs(REPORT_OK, 2));
        assert(s.phase == WAIT_EXIT);
        if (!i) advance_model(&s, obs(CANCEL, 3));
        advance_model(&s, obs(i == 1 ? REAP_ERROR : REAP_OK, i == 2 ? CHILD_MS : 4));
        assert(s.phase == FAILED && !s.pid && !s.completed);
    }
    puts("D2 host model OK");
    return 0;
}
