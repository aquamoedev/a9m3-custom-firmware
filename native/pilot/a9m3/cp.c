#include "internal.h"
#include "pilot_internal.h"

#include "cp_ranges.h"
#include "pilot_queue.h"

static Mutex mutex = MUTEX_INIT;
static int active;
static unsigned write_flags;
/* 0 = probe on first CODE write, 1 = UIPC v4 confirmed, -1 = unavailable */
static int uipc_v4_state;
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

void a9m3_cp_set_write_flags(unsigned flags)
{
    lock(&mutex);
    write_flags = flags & PILOT_A9M3_CP_WRITE;
    uipc_v4_state = 0;
    allow_submit(active && (record_call || write_flags));
    unlock(&mutex);
}

void a9m3_cp_record_bind(PilotRecordCall record)
{
    lock(&mutex);
    record_call = record;
    allow_submit(active && (record_call || write_flags));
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
        allow_submit(active && write_flags);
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
    if (!enabled) {
        record_call = NULL;
        write_flags = 0;
        uipc_v4_state = 0;
        a9m3_uipc_reset();
    }
    allow_submit(active && (record_call || write_flags));
    unlock(&mutex);
}

int a9m3_cp_allowed(uint64_t a, size_t n)
{
    return a9m3_span_allowed(a, n);
}

static PilotStatus check_read_locked(uint64_t a, const void *buf, size_t n)
{
    if (!buf || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (!active) return PILOT_STATUS_DISABLED;
    return a9m3_cp_allowed(a, n) ? PILOT_STATUS_OK : PILOT_STATUS_RANGE;
}

/* Validate a physical CP write target. Must be called under mutex. */
static PilotStatus check_phys_write_locked(uint64_t a, const void *next, size_t n, int *cls_out)
{
    if (!next || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (!active) return PILOT_STATUS_DISABLED;
    if (!a9m3_cp_allowed(a, n)) return PILOT_STATUS_RANGE;
    if (!write_flags) return PILOT_STATUS_DISABLED;
    int cls = a9m3_write_class(a, n);
    if (cls == A9_NONE) return PILOT_STATUS_RANGE; /* Boot prefix / RO are read-only */
    unsigned need = cls == A9_CODE ? PILOT_A9M3_CP_CODE_WRITE : PILOT_A9M3_CP_DATA_WRITE;
    if (!(write_flags & need)) return PILOT_STATUS_DISABLED;
    if (cls_out) *cls_out = cls;
    return PILOT_STATUS_OK;
}

static PilotStatus cp_read(uint64_t a, void *out, size_t n)
{
    if (record_key(a)) return record_io(a, out, NULL, NULL, n);
    lock(&mutex);
    PilotStatus rc = check_read_locked(a, out, n);
    if (rc == PILOT_STATUS_OK) {
        rc = a9m3_dma_read(a, out, n);
        if (rc == PILOT_STATUS_IO) {
            active = 0; /* ambiguous completion: no retries */
            write_flags = 0;
            allow_submit(0);
        }
    }
    unlock(&mutex);
    return rc;
}

static PilotStatus phys_data_write_locked(uint64_t a, const uint8_t *cur,
                                          const uint8_t *next, size_t n)
{
    for (size_t i = 0; i < n;) {
        if (cur[i] == next[i]) {
            ++i;
            continue;
        }
        size_t start = i;
        while (i < n && cur[i] != next[i]) ++i;
        PilotStatus rc = a9m3_dma_write(a + start, next + start, i - start);
        if (rc != PILOT_STATUS_OK) return rc;
    }
    return PILOT_STATUS_OK;
}

static PilotStatus phys_code_write_locked(uint64_t a, const uint8_t *cur,
                                          const uint8_t *next, size_t n)
{
    if (uipc_v4_state == 0) {
        uint32_t cp_res = 0u;
        PilotStatus probe_rc = a9m3_uipc_send_v4(0x00128000u, NULL, 0u, &cp_res);
        if (probe_rc == PILOT_STATUS_UNSUPPORTED) {
            uipc_v4_state = -1;
            return PILOT_STATUS_UNSUPPORTED;
        }
        if (cp_res == PILOT_CP_PATCH_BAD_WIDTH) {
            uipc_v4_state = 1;
        } else {
            uipc_v4_state = -1;
            return probe_rc == PILOT_STATUS_IO ? PILOT_STATUS_IO : PILOT_STATUS_UNSUPPORTED;
        }
    }
    if (uipc_v4_state < 0) return PILOT_STATUS_UNSUPPORTED;

    size_t first = 0, last = n;
    while (first < n && cur[first] == next[first]) ++first;
    while (last > first && cur[last - 1u] == next[last - 1u]) --last;

    for (size_t pos = first; pos < last;) {
        size_t chunk = last - pos;
        if (chunk > PILOT_A9M3_CP_UIPC_INLINE) chunk = PILOT_A9M3_CP_UIPC_INLINE;
        if (memcmp(cur + pos, next + pos, chunk) != 0) {
            PilotStatus rc = a9m3_uipc_send_v4((uint32_t)(a + pos), next + pos,
                                               (uint32_t)chunk, NULL);
            if (rc != PILOT_STATUS_OK) return rc;
        }
        pos += chunk;
    }
    return PILOT_STATUS_OK;
}

static PilotStatus phys_write(uint64_t a, const void *expected, const void *next, size_t n)
{
    lock(&mutex);
    int cls = A9_NONE;
    PilotStatus rc = check_phys_write_locked(a, next, n, &cls);
    if (rc != PILOT_STATUS_OK) {
        unlock(&mutex);
        return rc;
    }

    uint8_t cur[PILOT_CP_MEM_TRANSFER_MAX];
    uint8_t verify[PILOT_CP_MEM_TRANSFER_MAX];
    rc = a9m3_dma_read(a, cur, n);
    if (rc == PILOT_STATUS_OK && expected && memcmp(cur, expected, n) != 0)
        rc = PILOT_STATUS_CONFLICT;
    if (rc == PILOT_STATUS_OK && memcmp(cur, next, n) != 0) {
        if (cls == A9_CODE)
            rc = phys_code_write_locked(a, cur, (const uint8_t *)next, n);
        else
            rc = phys_data_write_locked(a, cur, (const uint8_t *)next, n);
        if (rc == PILOT_STATUS_OK) {
            rc = a9m3_dma_read(a, verify, n);
            if (rc == PILOT_STATUS_OK && memcmp(verify, next, n) != 0)
                rc = PILOT_STATUS_IO;
        }
    }
    if (rc == PILOT_STATUS_IO) {
        active = 0; /* ambiguous completion: no retries */
        write_flags = 0;
        allow_submit(0);
    }
    unlock(&mutex);
    return rc;
}

static PilotStatus cp_write(uint64_t a, const void *next, size_t n)
{
    return record_key(a) ? record_io(a, NULL, NULL, next, n) : phys_write(a, NULL, next, n);
}

static PilotStatus cp_patch(uint64_t a, const void *expected, const void *next, size_t n)
{
    if (!expected) return PILOT_STATUS_INVALID_ARGUMENT;
    return record_key(a) ? record_io(a, NULL, expected, next, n) : phys_write(a, expected, next, n);
}

static PilotStatus run_queued(uint64_t a, const void *old, const void *next, size_t n)
{
    return record_key(a) ? record_io(a, NULL, old, next, n) : phys_write(a, old, next, n);
}

static PilotStatus submit_async(uint64_t a, const void *old, const void *next, size_t n,
                                PilotCpMemCallback cb, void *user)
{
    if (!next || !n) return PILOT_STATUS_INVALID_ARGUMENT;
    if (record_key(a)) {
        if (n > PILOT_CP_RECORD_BYTES - (a - PILOT_CP_RECORD_KEY))
            return PILOT_STATUS_RANGE;
        lock(&mutex);
        PilotStatus gate = active && record_call ? PILOT_STATUS_OK : PILOT_STATUS_DISABLED;
        unlock(&mutex);
        if (gate != PILOT_STATUS_OK) return gate;
    } else {
        lock(&mutex);
        PilotStatus gate = check_phys_write_locked(a, next, n, NULL);
        unlock(&mutex);
        if (gate != PILOT_STATUS_OK) return gate;
    }
    lock(&admission);
    PilotStatus rc = PILOT_STATUS_DISABLED;
    if (accepting) {
        if (!started) started = pilot_queue_start(&jobs, run_queued);
        rc = started ? pilot_enqueue(&jobs, a, old, next, n, cb, user) : PILOT_STATUS_SYSTEM;
    }
    unlock(&admission);
    return rc;
}

static PilotStatus write_async(uint64_t a, const void *next, size_t n, PilotCpMemCallback cb, void *user)
{
    return submit_async(a, NULL, next, n, cb, user);
}

static PilotStatus patch_async(uint64_t a, const void *expected, const void *next, size_t n,
                               PilotCpMemCallback cb, void *user)
{
    if (!expected) return PILOT_STATUS_INVALID_ARGUMENT;
    return submit_async(a, expected, next, n, cb, user);
}

const PilotCpMemApi a9m3_cp_api = {
    .struct_size = sizeof(PilotCpMemApi), .read = cp_read, .write = cp_write,
    .patch = cp_patch, .write_async = write_async, .patch_async = patch_async,
};
