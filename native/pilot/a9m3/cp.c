#include "internal.h"
#include "pilot_internal.h"

/* 4.00 boot layout +0x20000, map calls from 0x108398. Never round
 * a section up to a page. Gaps, boot workspace, BSS and XIP fail closed. */
struct span { uint32_t lo, hi; };
static const struct span windows[] = {
    {0x00108000, 0x00108398}, /* only the initial boot prefix */
    {0x00128000, 0x00ccb8f0}, /* CODE */
    {0x00ccc000, 0x01373db8}, /* RO */
    {0x01374000, 0x014afc78}, /* initialized DATA, mutable at runtime */
};
/* Whole hook pages for both generations of extensions. Keep the legacy
 * shutter cave reserved even when the combined build uses AP-only sound. */
static const struct span reserved[] = {
    {0x00108398, 0x00128000}, /* stub, stack, slack, a9clut RW/RX */
    {0x00245000, 0x00246000}, {0x002b7000, 0x002b8000},
    {0x00384000, 0x00385000}, {0x00387000, 0x00388000}, {0x0038e000, 0x0038f000},
    {0x00482000, 0x00484000}, {0x00670000, 0x00671000}, {0x007ab000, 0x007ac000},
    {0x0095c000, 0x0095d000}, {0x00b6e000, 0x00b6f000}, {0x00b70000, 0x00b71000},
    {0x00d006a4, 0x00d02724}, {0x01151000, 0x01152000},
};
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
    if (!n || n > PILOT_CP_MEM_TRANSFER_MAX || a > UINT32_MAX) return 0;
    for (size_t i = 0; i < sizeof reserved / sizeof *reserved; ++i)
        if (a < reserved[i].hi && a + n > reserved[i].lo) return 0;
    for (size_t i = 0; i < sizeof windows / sizeof *windows; ++i)
        if (a >= windows[i].lo && a + n <= windows[i].hi) return 1;
    return 0;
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
