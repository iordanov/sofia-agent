/* Pure offline reducer. No kernel calls, guest launcher or permission output. */
#ifndef SOFIA_R4_LIFECYCLE_H
#define SOFIA_R4_LIFECYCLE_H
#include <stdint.h>

enum phase { IDLE, CREDENTIALS, PROBING, WAIT_EXIT, TERM_PENDING,
             KILL_PENDING, COMPLETE, FAILED, UNRESOLVED };
enum event { CHILD, DROP_CONFIRMED, REPORT_OK, REAP_OK, REAP_ERROR, CANCEL, TICK };
struct observation {
    enum event type;
    uint32_t ms, pid, uid, gid, groups, terminal;
};
struct lifecycle {
    enum phase phase;
    uint32_t last, deadline, pid, completed;
};
enum { TERM_COUNT = 5, CHILD_MS = 10000, GRACE_MS = 1000, TOTAL_MS = 60000 };

static inline void stop_model(struct lifecycle *s, uint32_t now)
{
    if (!s->pid) {
        s->phase = FAILED;
    } else if (s->phase != TERM_PENDING && s->phase != KILL_PENDING) {
        s->phase = TERM_PENDING;
        s->deadline = now + GRACE_MS;
    }
}

/* Zero-initialize once. Time is elapsed monotonic milliseconds from start.
 * A reap denotes a collected status for the tracked child, never a signal request. */
static inline void advance_model(struct lifecycle *s, struct observation e)
{
    if (s->phase >= COMPLETE) return;
    if (e.ms < s->last || e.ms >= TOTAL_MS) {
        s->phase = s->pid ? UNRESOLVED : FAILED;
        return;
    }
    s->last = e.ms;
    if (s->pid && e.ms >= s->deadline) {
        if (s->phase == KILL_PENDING) {
            s->phase = UNRESOLVED;
            return;
        }
        if (s->phase == TERM_PENDING) {
            s->phase = KILL_PENDING;
            s->deadline = e.ms + GRACE_MS;
        } else {
            stop_model(s, e.ms);
        }
    }
    if (e.type == TICK) return;
    if (e.type == CANCEL) {
        stop_model(s, e.ms);
        return;
    }
    if (s->phase == IDLE) {
        if (e.type != CHILD || e.pid < 2 || e.pid > 4194304 ||
            e.terminal != s->completed) {
            s->phase = FAILED;
            return;
        }
        s->pid = e.pid;
        s->phase = CREDENTIALS;
        s->deadline = e.ms + CHILD_MS;
        return;
    }
    if (e.pid != s->pid || e.terminal != s->completed) {
        stop_model(s, e.ms);
        return;
    }
    if (e.type == REAP_OK || e.type == REAP_ERROR) {
        s->pid = 0;
        if (e.type != REAP_OK || s->phase != WAIT_EXIT) {
            s->phase = FAILED;
            return;
        }
        s->phase = ++s->completed == TERM_COUNT ? COMPLETE : IDLE;
        return;
    }
    if (s->phase == CREDENTIALS && e.type == DROP_CONFIRMED &&
        e.uid == 65534 && e.gid == 65534 && !e.groups) {
        s->phase = PROBING;
    } else if (s->phase == PROBING && e.type == REPORT_OK) {
        s->phase = WAIT_EXIT;
    } else {
        stop_model(s, e.ms);
    }
}
#endif
