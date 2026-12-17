#define _GNU_SOURCE
#include "internal.h"
#include "cp_ranges.h"
#include "pilot_mod_util.h"
#include <dlfcn.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Sony A9M3 (4.00) AP -> CP UIPC v4 transport over MQ 0x90030001.
 * Resolves live OSAL symbols from libosal_uipc.so (already mapped in im.elf)
 * and polls the pinned CP status page at PILOT_A9M3_CP_STATUS_VA (0x00111FC0)
 * via /dev/pcidma. Caller holds CP mutex. */

typedef int (*osal_valloc_fn)(uint32_t route, void **out_msg, uint32_t size, int32_t timeout);
typedef void (*osal_set_src_fn)(void *msg, uint32_t src);
typedef int (*osal_snd_fn)(uint32_t route, void *msg);
typedef int (*osal_free_fn)(uint32_t route, void *msg);

enum {
    UIPC_TIMEOUT_MS = 1000,
    UIPC_WAIT_US = 1000000u,
    UIPC_FAST_STEP_US = 200u,
    UIPC_SLOW_STEP_US = 1000u,
    UIPC_FAST_BUDGET_US = 5000u,
};

static int osal_ready;
static osal_valloc_fn fn_valloc;
static osal_set_src_fn fn_set_src;
static osal_snd_fn fn_snd;
static osal_free_fn fn_free;
static uint32_t uipc_seq;

static int resolve_osal(void)
{
    if (!osal_ready) {
        fn_valloc = (osal_valloc_fn)dlsym(RTLD_DEFAULT, "osal_valloc_msg_wait");
        fn_set_src = (osal_set_src_fn)dlsym(RTLD_DEFAULT, "osal_set_msg_src");
        fn_snd = (osal_snd_fn)dlsym(RTLD_DEFAULT, "osal_snd_msg");
        fn_free = (osal_free_fn)dlsym(RTLD_DEFAULT, "osal_free_msg");
        if (fn_valloc && fn_snd && fn_free) osal_ready = 1;
    }
    return osal_ready;
}

static PilotStatus map_cp_result(uint32_t res)
{
    if (res == PILOT_CP_PATCH_OK) return PILOT_STATUS_OK;
    if (res == PILOT_CP_PATCH_BAD_HEADER) return PILOT_STATUS_UNSUPPORTED;
    if (res == PILOT_CP_PATCH_OLD_MISMATCH) return PILOT_STATUS_CONFLICT;
    if (res == PILOT_CP_PATCH_BAD_TARGET || res == PILOT_CP_PATCH_BAD_WIDTH)
        return PILOT_STATUS_RANGE;
    return PILOT_STATUS_IO;
}

static uint64_t monotonic_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static PilotStatus wait_status_ack(uint32_t seq, uint32_t *cp_res_out)
{
    uint8_t st[PILOT_A9M3_CP_STATUS_BYTES];
    uint64_t t0 = monotonic_us();
    uint32_t iters = 0u;
    for (;;) {
        uint64_t elapsed = monotonic_us() - t0;
        uint32_t step = elapsed < UIPC_FAST_BUDGET_US ? UIPC_FAST_STEP_US : UIPC_SLOW_STEP_US;
        usleep(step);
        if (a9m3_dma_read_status(st, sizeof st) == PILOT_STATUS_OK &&
            pm_rd_u32(st, 0) == PILOT_A9M3_CP_UIPC_MAGIC &&
            pm_rd_u32(st, 4) == seq) {
            if (cp_res_out) *cp_res_out = pm_rd_u32(st, 8);
            return PILOT_STATUS_OK;
        }
        ++iters;
        if (monotonic_us() - t0 >= UIPC_WAIT_US || iters >= 1000u) break;
    }
    return PILOT_STATUS_IO;
}

void a9m3_uipc_reset(void)
{
    osal_ready = 0;
    fn_valloc = NULL;
    fn_set_src = NULL;
    fn_snd = NULL;
    fn_free = NULL;
}

PilotStatus a9m3_uipc_send_v4(uint32_t addr, const uint8_t *data, uint32_t size,
                              uint32_t *cp_res_out)
{
    if (cp_res_out) *cp_res_out = 0u;
    if (size > PILOT_A9M3_CP_UIPC_INLINE || (size && !data))
        return PILOT_STATUS_INVALID_ARGUMENT;
    if (!resolve_osal()) return PILOT_STATUS_UNSUPPORTED;

    if (!++uipc_seq) ++uipc_seq;
    uint32_t seq = uipc_seq;
    /* size == 0 builds the 20-byte instant v4 probe (seq at +4 and +16). */
    uint32_t msg_bytes = size == 0u
        ? PILOT_A9M3_CP_UIPC_PROBE
        : (PILOT_A9M3_CP_UIPC_HDR + PILOT_A9M3_CP_UIPC_ENT + size);

    void *msg = NULL;
    if (fn_valloc(PILOT_A9M3_CP_UIPC_ROUTE, &msg, msg_bytes, UIPC_TIMEOUT_MS) != 0 || !msg)
        return PILOT_STATUS_IO;
    if (fn_set_src) fn_set_src(msg, PILOT_A9M3_CP_UIPC_SRC);

    uint8_t *b = (uint8_t *)msg;
    b[0] = PILOT_A9M3_CP_UIPC_TYPE;
    b[1] = PILOT_A9M3_CP_UIPC_CMD;
    b[2] = PILOT_A9M3_CP_UIPC_VER_V4;
    b[3] = 0u;
    pm_wr_u32(b, 4, seq);
    pm_wr_u32(b, 8, addr);
    pm_wr_u16(b, 12, (uint16_t)size);
    if (size == 0u) {
        b[14] = 0u;
        b[15] = 0u;
        pm_wr_u32(b, 16, seq);
    } else {
        memcpy(b + PILOT_A9M3_CP_UIPC_HDR + PILOT_A9M3_CP_UIPC_ENT, data, size);
    }

    if (fn_snd(PILOT_A9M3_CP_UIPC_ROUTE, msg) != 0) {
        (void)fn_free(PILOT_A9M3_CP_UIPC_ROUTE, msg);
        return PILOT_STATUS_IO;
    }

    uint32_t cp_res = 0u;
    PilotStatus rc = wait_status_ack(seq, &cp_res);
    if (rc != PILOT_STATUS_OK) return rc;
    if (cp_res_out) *cp_res_out = cp_res;
    return map_cp_result(cp_res);
}
