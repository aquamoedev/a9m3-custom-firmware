#include "evf_runtime.h"
#include "cp_engine.h"
#include "cache_common.h"
#include "live_origin.h"

enum {
    PARAMS = 0x020592b0, REFLECT = 0x36, ACTIVE = 0x0205bfac, SLOT0 = 0x02059ff0,
    STRIDE = 0xa94, BLOCK = 0x1ac, META = 0x18, WORK = BLOCK + 4,
    FACTORY_CB = 0x0205e470, DIRECT_CB = 0x0048371d,
    CORE_FRAME = 0x80, CALLBACK_FRAME = 0x28,
    CORE_WORK = 0x24, CORE_VETO = 6
};

/* The bridge sets this to the stock callback's entry SP. Shared Gamma
 * sites must match the exact frame and work pointer before reporting an
 * event. In particular, another consumer of the same table is not evidence. */
uint32_t a9evf_runtime_callback_sp;
static a9evf_job *current_job;
static uint32_t metadata_seen;
extern void a9evf_runtime_factory(const uint8_t *cfg_header, uint8_t *dst);

static uint32_t active_index(void) {
    return *(const volatile uint8_t *)(uintptr_t)ACTIVE;
}

static uint8_t *slot(uint32_t i) {
    return (uint8_t *)(uintptr_t)(SLOT0 + i * STRIDE);
}

static int stock_direct_callback(void) {
    return *(const volatile uint32_t *)(uintptr_t)FACTORY_CB == DIRECT_CB;
}

static int current_owner(uint32_t owner, uint32_t ticket) {
    return ticket && a9clut_is_custom_marker(owner) &&
           __atomic_load_n(&g_a9clut_cp.active_marker, __ATOMIC_ACQUIRE) == owner &&
           stock_direct_callback() && a9clut_cp_live_ticket() == ticket &&
           __atomic_load_n(&g_a9clut_cp.active_marker, __ATOMIC_ACQUIRE) == owner;
}

void a9evf_runtime_event(uintptr_t sp, uint32_t event, const uint8_t *first,
                        const uint8_t *second) {
    const uint32_t core = event <= A9EVF_DIRECT_COPY || event == CORE_VETO;
    uintptr_t entry = __atomic_load_n(&a9evf_runtime_callback_sp, __ATOMIC_ACQUIRE);
    if (!entry || sp + CALLBACK_FRAME + (core ? CORE_FRAME : 0u) != entry) return;
    a9evf_job *job = current_job;
    if (!job) return;
    const uint8_t *work = core ? *(const uint8_t *const *)(sp + CORE_WORK) : second;
    if (work != slot(job->dst) + WORK) return;
    if (event == A9EVF_MAIN_METADATA) metadata_seen = 1;
    a9evf_observe(job, work, event == CORE_VETO ? A9EVF_VETO : event,
                  first, core ? second : 0);
}

int a9evf_runtime_refresh(uint32_t context, const uint8_t *params, uint8_t *dst) {
    uint32_t active;
    if (context || (uintptr_t)params != PARAMS ||
        (active = active_index()) > 1u || dst != slot(active ^ 1u) ||
        !g_a9clut_cp.initialized)
        return 0;

    uint32_t marker = __atomic_load_n(&g_a9clut_cp.active_marker, __ATOMIC_ACQUIRE);
    int prior = a9evf_has_authored();
    uint32_t ticket = ((const volatile uint8_t *)params)[REFLECT] == 1u &&
                      a9clut_is_custom_marker(marker) ? a9clut_cp_live_ticket() : 0u;
    int eligible = current_owner(marker, ticket);
    if (!prior && !eligible) return 0;

    a9evf_job job;
    int action = a9evf_begin((uint32_t)eligible, &job);
    if (action == A9EVF_NATIVE) return 0;
    job.ticket = ticket;
    if (!job.epoch || job.dst != (active ^ 1u) || active_index() != active) {
        a9evf_finish_before_ready(&job, 0, current_owner);
        return !job.epoch && active_index() == active && action == A9EVF_REBUILD ? 2 : 0;
    }
    if (job.recipe && (job.owner != marker || !current_owner(marker, job.ticket))) {
        job.recipe = 0;
        job.owner = 0; /* Rebuild without attributing this result to either marker. */
        job.decision = (uint32_t)(action = A9EVF_REBUILD);
    }

    /* Always have a native result to fall back to on an in-flight source
     * change. Never copy a previously authored pair on the production path. */
    if (action == A9EVF_REUSE && (job.recipe || prior))
        job.decision = (uint32_t)(action = A9EVF_REBUILD);

    int completed = 0;
    if (action == A9EVF_REBUILD) {
        metadata_seen = 0;
        current_job = &job;
        a9evf_runtime_factory(params + 0x2c, dst);
        __atomic_store_n(&a9evf_runtime_callback_sp, 0, __ATOMIC_RELEASE);
        current_job = 0;
        if (metadata_seen) completed = a9evf_after_rebuild_checked(&job, current_owner);
    } else {
        const uint8_t *src = slot(active);
        /* Same extents and order as the stock copy at B6E974..B6E996. */
        cache_copy(dst + BLOCK, src + BLOCK, A9EVF_BLOCK_BYTES);
        cache_copy(dst + META, src + META, A9EVF_META_BYTES);
        completed = a9evf_after_copy(&job);
    }
    a9evf_finish_before_ready(&job, (uint32_t)completed, current_owner);
    return 1;
}
