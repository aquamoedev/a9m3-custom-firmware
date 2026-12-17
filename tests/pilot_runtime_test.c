#ifdef NDEBUG
#error "pilot_runtime_test requires assertions"
#endif
#include "pilot_frame.h"
#include "pilot_internal.h"
#include "pilot_mod_util.h"
#include <assert.h>
#include <string.h>

#define OK PILOT_STATUS_OK
#define RANGE PILOT_STATUS_RANGE
#define INVALID PILOT_STATUS_INVALID_ARGUMENT

static void test_ap(const PilotApi *api)
{
    uint8_t zero[65] = {0}, next[65], buf[4097];
    const uintptr_t bases[] = {PILOT_AP_RW, PILOT_AP_RO};
    memset(next, 0x5a, sizeof(next));
    for (unsigned i = 0; i < 2; ++i) {
        uintptr_t base = bases[i], end = base + PILOT_AP_BYTES;
        assert(api->memory_read(end - 4096, buf, 4096) == OK);
        assert(api->memory_read(end - 1, buf, 2) == RANGE);
        assert(api->memory_read(base - 1, buf, 1) == RANGE);
        assert(api->memory_read(base, buf, sizeof(buf)) == RANGE);
        assert(api->memory_read(base, buf, 0) == INVALID);
        assert(api->memory_patch(end - 63, zero, next, 64) == RANGE);
        assert(api->memory_patch(base, zero, next, 65) == INVALID);
        assert(api->memory_patch(base, zero, next, 0) == INVALID);
        assert(api->memory_patch(end - 64, zero, next, 64) == OK);
        assert(api->memory_patch(end - 64, zero, zero, 64) == PILOT_STATUS_CONFLICT);
        assert(api->memory_read(end - 64, buf, 64) == OK && !memcmp(buf, next, 64));
    }
    assert(api->memory_read(UINTPTR_MAX, buf, 1) == RANGE);
    /* A no-op must leave the single-use enable-write fault armed. */
    assert(pilot_ap_test_protect(1) == 0);
    assert(api->memory_patch(PILOT_AP_RO, zero, zero, 1) == OK);
    assert(api->memory_patch(PILOT_AP_RO, zero, next, 1) == PILOT_STATUS_SYSTEM);
    assert(api->memory_read(PILOT_AP_RO, buf, 1) == OK && buf[0] == 0);
    assert(api->memory_patch(PILOT_AP_RO, zero, next, 1) == OK);
    assert(pilot_ap_test_protect(2) == 0); /* back to RO after success */
    assert(api->memory_patch(PILOT_AP_RO, next, zero, 1) == PILOT_STATUS_SYSTEM);
    assert(api->memory_read(PILOT_AP_RO, buf, 1) == PILOT_STATUS_DISABLED);
    assert(api->memory_patch(PILOT_AP_RW, zero, next, 1) == PILOT_STATUS_DISABLED);
}

/* Independent wire vector: v4, seq 1, CODE offset 0x3000, 2048 bytes. */
static void test_v4_frame(void)
{
    PilotStore s = {0};
    uint8_t frame[14 + 2049] = {0x7e, 4, 0, 0, 1, 0, 0, 0, 0, 0x30, 0, 0, 0, 8};
    frame[14] = 17;
    frame[14 + 2047] = 23;
    assert(pilot_frame_apply(&s, frame, 14 + 2048) == OK);
    assert(s.code[0] == 17 && s.code[2047] == 23 && s.code[2048] == 0);
    frame[12] = 1;
    assert(pilot_frame_apply(&s, frame, sizeof(frame)) == RANGE);
    frame[1] = 3;
    frame[12] = 0;
    assert(pilot_frame_apply(&s, frame, 14 + 2048) == INVALID);
}

static void stats(unsigned want_frames, unsigned want_writes)
{
    unsigned frames, writes;
    pilot_cp_test_stats(&frames, &writes, 0);
    assert(frames == want_frames && writes == want_writes);
}

static void test_cp(const PilotApi *api)
{
    const PilotCpMemApi *cp = api->cp_mem;
    uint8_t data[4097], old[4097] = {0}, out[4097];
    memset(data, 0x36, sizeof(data));
    const uint64_t bad[] = {PILOT_CP_DATA - 1, PILOT_CP_DATA + PILOT_CP_BYTES - 1,
        PILOT_CP_CODE + PILOT_CP_BYTES - 1, PILOT_CP_RESERVED - 1,
        PILOT_CP_RESERVED + PILOT_CP_RESERVED_BYTES - 1, UINT64_MAX};
    for (size_t i = 0; i < sizeof(bad)/sizeof(*bad); ++i) {
        assert(cp->read(bad[i], out, 2) == RANGE);
        assert(cp->write(bad[i], data, 2) == RANGE);
        assert(cp->patch(bad[i], old, data, 2) == RANGE);
        assert(cp->write_async(bad[i], data, 2, NULL, NULL) == RANGE);
        assert(cp->patch_async(bad[i], old, data, 2, NULL, NULL) == RANGE);
    }
    assert(cp->read(PILOT_CP_RESERVED - 1, out, 1) == OK);
    assert(cp->read(PILOT_CP_RESERVED + PILOT_CP_RESERVED_BYTES, out, 1) == OK);
    assert(cp->read(PILOT_CP_DATA, out, sizeof(out)) == RANGE);
    assert(cp->write(PILOT_CP_CODE, data, sizeof(data)) == RANGE);
    assert(cp->write(PILOT_CP_DATA, data, 4096) == OK);
    stats(0, 1);
    assert(cp->patch(PILOT_CP_DATA, old, old, 4096) == PILOT_STATUS_CONFLICT);
    assert(cp->read(PILOT_CP_DATA, out, 4096) == OK && !memcmp(out, data, 4096));
    assert(cp->patch(PILOT_CP_DATA, data, old, 4096) == OK);
    stats(0, 2);

    /* 2049 changed bytes need two inline frames. Changing only the tail of
     * the same request must send only its second frame. */
    assert(cp->patch(PILOT_CP_CODE, old, data, 2049) == OK);
    stats(2, 3);
    assert(cp->write(PILOT_CP_CODE, data, 2049) == OK);
    stats(2, 3);
    data[2048] ^= 0xff;
    assert(cp->write(PILOT_CP_CODE, data, 2049) == OK);
    stats(3, 4);
    assert(cp->read(PILOT_CP_CODE, out, 2049) == OK && !memcmp(data, out, 2049));

    uint32_t applied = 0, skipped = 0;
    uint64_t addr = PILOT_CP_CODE + 3000;
    assert(pm_cp_patch_idempotent(api, addr, data, data, 1, &applied, &skipped) == PILOT_STATUS_CONFLICT);
    assert(applied == 0 && skipped == 0);
    assert(pm_cp_patch_idempotent(api, addr, old, data, 1, &applied, &skipped) == OK);
    assert(pm_cp_patch_idempotent(api, addr, old, data, 1, &applied, &skipped) == OK);
    assert(applied == 1 && skipped == 1);
    stats(4, 5);
    unsigned f, w;
    pilot_cp_test_stats(&f, &w, 1);
    assert(cp->write(PILOT_CP_DATA, data, 1) == PILOT_STATUS_IO);
    assert(cp->read(PILOT_CP_DATA, out, 1) == OK && out[0] != data[0]);
}

/* A gate callback holds the sole worker until BOTH jobs are enqueued and
 * their caller-owned buffers changed. No sleeps or scheduler assumptions. */
static Mutex gate = MUTEX_INIT;
static Cond changed = COND_INIT;
static int released;
#ifdef _WIN32
static DWORD submitter;
#define THREAD_ID() GetCurrentThreadId()
#define ON_WORKER() (THREAD_ID() != submitter)
#else
static pthread_t submitter;
#define THREAD_ID() pthread_self()
#define ON_WORKER() (!pthread_equal(THREAD_ID(), submitter))
#endif
static void hold_worker(PilotStatus status, void *unused)
{
    (void)unused;
    assert(status == OK && ON_WORKER());
    lock(&gate);
    while (!released) wait_cond(&changed, &gate);
    unlock(&gate);
}

typedef struct { const PilotCpMemApi *cp; uint64_t addr; uint8_t want; unsigned calls; } Result;
static void check_job(PilotStatus status, void *user)
{
    Result *r = user;
    uint8_t value;
    assert(status == OK && ON_WORKER());
    assert(r->cp->read(r->addr, &value, 1) == OK && value == r->want);
    ++r->calls;
}

static void test_async_and_close(const PilotCpMemApi *cp)
{
    uint8_t value = 17, expected = 0, replacement = 34;
    Result a = {cp, PILOT_CP_DATA + 42, value, 0};
    Result b = {cp, PILOT_CP_CODE + 4200, replacement, 0};
    Result c = {cp, b.addr + 1, value, 0};
    Result d = {cp, a.addr + 1, replacement, 0};
    submitter = THREAD_ID();
    assert(cp->write_async(a.addr, &expected, 1, hold_worker, NULL) == OK);
    assert(cp->write_async(a.addr, &value, 1, check_job, &a) == OK);
    assert(cp->patch_async(b.addr, &expected, &replacement, 1, check_job, &b) == OK);
    assert(cp->write_async(c.addr, &value, 1, check_job, &c) == OK);
    assert(cp->patch_async(d.addr, &expected, &replacement, 1, check_job, &d) == OK);
    value = expected = replacement = 0xff;
    lock(&gate); released = 1; wake(&changed); unlock(&gate);
    pilot_fixture_close(); /* joins the worker before accessing callback state */
    assert(a.calls == 1 && b.calls == 1 && c.calls == 1 && d.calls == 1);
}

int main(void)
{
    pilot_fixture_close();
    pilot_ap_test_protect(2); /* fail initial RO protection, then retry */
    assert(!pilot_fixture_open());
    pilot_fixture_close();
    const PilotApi *api = pilot_fixture_open();
    assert(pm_has_appfw_memory(api) && pm_has_cp_async(api));
    assert(api->struct_size == sizeof(*api) && api->version_string && *api->version_string);
    assert(api->feature_flags == (PILOT_FEATURE_APPFW_MEMORY | PILOT_FEATURE_CP_MEMORY));
    test_v4_frame();
    test_cp(api);
    assert(pilot_fixture_open() == api);
    stats(4, 6); /* repeated open did not reset storage or restart the worker */
    test_ap(api);
    test_async_and_close(api->cp_mem);
    pilot_fixture_close();
    api = pilot_fixture_open();
    uint8_t v = 1;
    assert(api && api->memory_read(PILOT_AP_RO, &v, 1) == OK && v == 0);
    assert(api->cp_mem->read(PILOT_CP_CODE, &v, 1) == OK && v == 0);
    stats(0, 0);
    pilot_fixture_close();
    return 0;
}
