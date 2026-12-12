#include "internal.h"
#include "pilot_internal.h"

#include "cp_ranges.h"
#include "pilot_queue.h"

static Mutex mutex = MUTEX_INIT;
static int active;
static PilotRecordCall record_call;
/* Admission is separate from the RPC mutex. Submitting a job never waits for
 * device replies. Lock order: transaction -> admission -> queue. */
static PilotQueue jobs = PILOT_QUEUE_INIT;
static Mutex admission = MUTEX_INIT;
static int accepting, started;

static void allow_submit(int allow)
{
    lock(&admission);
    accepting = allow;
    unlock(&admission);
}

void a9m3_cp_record_bind(PilotRecordCall record)
{
    lock(&mutex);
    record_call = record;
    allow_submit(active && record);
    unlock(&mutex);
}

/* Logical record keys never enter address translation or the device backend. */
static int record_key(uint64_t key)
{
    return key >= PILOT_CP_RECORD_KEY && key - PILOT_CP_RECORD_KEY < PILOT_CP_RECORD_BYTES;
}
static PilotStatus record_io(uint64_t key, void *out, const void *old, const void *next, size_t n)
{
    if ((!out && !next) || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (!record_key(key) || n > PILOT_CP_RECORD_BYTES - (key - PILOT_CP_RECORD_KEY))
        return PILOT_STATUS_RANGE;
    lock(&mutex);
    PilotStatus rc = active && record_call
        ? record_call(out, old, next, n, (uint32_t)(key - PILOT_CP_RECORD_KEY)) : PILOT_STATUS_DISABLED;
    if (rc == PILOT_STATUS_IO) {
        record_call = NULL;
        allow_submit(0);
    }
    unlock(&mutex);
    return rc;
}

void a9m3_cp_enable(int enabled)
{
    if (!enabled) {
        /* Close has one owner. Let accepted work complete before unbinding.
         * Callbacks run without any AP, CP or queue mutex held. */
        lock(&admission);
        accepting = 0;
        int drain = started;
        started = 0;
        unlock(&admission);
        if (drain) pilot_queue_drain(&jobs);
    }
    lock(&mutex);
    active = enabled;
    if (!enabled) record_call = NULL;
    allow_submit(active && record_call);
    unlock(&mutex);
}

int a9m3_cp_allowed(uint64_t a, size_t n)
{
    return a9m3_span_allowed(a, n);
}
static PilotStatus check(uint64_t a, const void *buf, size_t n)
{
    if (!buf || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (!active) return PILOT_STATUS_DISABLED;
    return a9m3_cp_allowed(a, n) ? PILOT_STATUS_OK : PILOT_STATUS_RANGE;
}

static PilotStatus cp_read(uint64_t a, void *out, size_t n)
{
    if (record_key(a)) return record_io(a, out, NULL, NULL, n);
    lock(&mutex);
    PilotStatus rc = check(a, out, n);
    if (rc == PILOT_STATUS_OK) {
        rc = a9m3_dma_read(a, out, n);
        if (rc == PILOT_STATUS_IO) {
            active = 0; /* ambiguous completion: no retries */
            allow_submit(0);
        }
    }
    unlock(&mutex);
    return rc;
}

/* Physical addresses never enter the record service or queue. */
static PilotStatus deny_write(uint64_t a, const void *next, size_t n)
{
    lock(&mutex);
    PilotStatus rc = check(a, next, n);
    unlock(&mutex);
    return rc == PILOT_STATUS_OK ? PILOT_STATUS_DISABLED : rc;
}
static PilotStatus cp_write(uint64_t a, const void *next, size_t n)
{
    return record_key(a) ? record_io(a, NULL, NULL, next, n) : deny_write(a, next, n);
}
static PilotStatus cp_patch(uint64_t a, const void *expected, const void *next, size_t n)
{
    if (!expected) return PILOT_STATUS_INVALID_ARGUMENT;
    return record_key(a) ? record_io(a, NULL, expected, next, n) : deny_write(a, next, n);
}
static PilotStatus run_record(uint64_t key, const void *old, const void *next, size_t n)
{
    return record_io(key, NULL, old, next, n);
}
static PilotStatus submit_record(uint64_t key, const void *old, const void *next, size_t n,
                                 PilotCpMemCallback cb, void *user)
{
    if (!record_key(key)) return deny_write(key, next, n);
    if (!next || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (n > PILOT_CP_RECORD_BYTES - (key - PILOT_CP_RECORD_KEY))
        return PILOT_STATUS_RANGE;
    lock(&admission);
    PilotStatus rc = PILOT_STATUS_DISABLED;
    if (accepting) {
        if (!started) started = pilot_queue_start(&jobs, run_record);
        rc = started ? pilot_enqueue(&jobs, key, old, next, n, cb, user) : PILOT_STATUS_SYSTEM;
    }
    unlock(&admission);
    return rc;
}
static PilotStatus write_async(uint64_t a, const void *next, size_t n, PilotCpMemCallback cb, void *user)
{
    return submit_record(a, NULL, next, n, cb, user);
}
static PilotStatus patch_async(uint64_t a, const void *expected, const void *next, size_t n,
                              PilotCpMemCallback cb, void *user)
{
    if (!expected) return PILOT_STATUS_INVALID_ARGUMENT;
    return submit_record(a, expected, next, n, cb, user);
}
const PilotCpMemApi a9m3_cp_api = {
    .struct_size = sizeof(PilotCpMemApi), .read = cp_read, .write = cp_write,
    .patch = cp_patch, .write_async = write_async, .patch_async = patch_async,
};
