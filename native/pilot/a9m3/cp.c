#include "internal.h"
#include "pilot_internal.h"

#include "cp_ranges.h"

static Mutex mutex = MUTEX_INIT;
static int active;

void a9m3_cp_enable(int enabled)
{
    lock(&mutex);
    active = enabled;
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
    lock(&mutex);
    PilotStatus rc = check(a, out, n);
    if (rc == PILOT_STATUS_OK) {
        rc = a9m3_dma_read(a, out, n);
        if (rc == PILOT_STATUS_IO) active = 0; /* ambiguous completion: no retries */
    }
    unlock(&mutex);
    return rc;
}

/* No verified writer or UIPC handler. Gate even equal patches before any
 * diff read, queue, callback or device access. Diff writes remain fixture-only. */
static PilotStatus cp_write(uint64_t a, const void *next, size_t n)
{
    lock(&mutex);
    PilotStatus rc = check(a, next, n);
    unlock(&mutex);
    return rc == PILOT_STATUS_OK ? PILOT_STATUS_DISABLED : rc;
}
static PilotStatus cp_patch(uint64_t a, const void *expected, const void *next, size_t n)
{
    return expected ? cp_write(a, next, n) : PILOT_STATUS_INVALID_ARGUMENT;
}
static PilotStatus write_async(uint64_t a, const void *next, size_t n, PilotCpMemCallback cb, void *user)
{
    (void)cb; (void)user;
    return cp_write(a, next, n);
}
static PilotStatus patch_async(uint64_t a, const void *expected, const void *next, size_t n,
                              PilotCpMemCallback cb, void *user)
{
    (void)cb; (void)user;
    return cp_patch(a, expected, next, n);
}
const PilotCpMemApi a9m3_cp_api = {
    .struct_size = sizeof(PilotCpMemApi), .read = cp_read, .write = cp_write,
    .patch = cp_patch, .write_async = write_async, .patch_async = patch_async,
};
