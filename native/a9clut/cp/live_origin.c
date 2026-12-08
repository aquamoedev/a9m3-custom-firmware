#include "live_origin.h"
#include "a9clut_abi.h"
#include "cp_engine.h"
#include "live_style_tag.h"
#include "cache_common.h"

/* One atomic word: epoch | eligible | in-flight native writers. Invalidated
 * before any guarded writer runs. An overlapping writer or OFF vetoes the
 * in-flight candidate even if that candidate is the last one to return. */
enum { WRITERS = 0x7f, ELIGIBLE = 0x80, EPOCH = 0x100 };
static uint32_t live_state;

static uint32_t enter_write(void) {
    uint32_t old = __atomic_load_n(&live_state, __ATOMIC_ACQUIRE);
    for (;;) {
        if (old == UINT32_MAX) return old;
        uint32_t next = UINT32_MAX;
        if ((old & ~0xffu) != 0xffffff00u && (old & WRITERS) != WRITERS)
            next = (old & ~ELIGIBLE) + EPOCH + 1u;
        if (__atomic_compare_exchange_n(&live_state, &old, next, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return next;
    }
}

static void leave_write(uint32_t ticket, int direct) {
    uint32_t old = __atomic_load_n(&live_state, __ATOMIC_ACQUIRE);
    for (;;) {
        if (old == UINT32_MAX || !(old & WRITERS)) return;
        uint32_t next = old - 1u;
        if (direct && old == ticket && (ticket & WRITERS) == 1u)
            next |= ELIGIBLE;
        if (__atomic_compare_exchange_n(&live_state, &old, next, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return;
    }
}

void a9clut_cp_live_invalidate(void) {
    uint32_t old = __atomic_load_n(&live_state, __ATOMIC_ACQUIRE);
    for (;;) {
        if (old == UINT32_MAX) return;
        uint32_t next = (old & ~0xffu) == 0xffffff00u ? UINT32_MAX
                      : (old & ~ELIGIBLE) + EPOCH;
        if (__atomic_compare_exchange_n(&live_state, &old, next, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return;
    }
}

uint32_t a9clut_cp_live_ticket(void) {
    uint32_t state = __atomic_load_n(&live_state, __ATOMIC_ACQUIRE);
    if ((state & 0xffu) != ELIGIBLE) return 0;
    const volatile uint32_t *raw =
        (const volatile uint32_t *)(uintptr_t)(A9CLUT_CP_PROP_STATE_BASE + 0xAECu);
    return *raw == 0u && state == __atomic_load_n(&live_state, __ATOMIC_ACQUIRE) ? state : 0u;
}

__attribute__((retain)) int a9clut_cp_live_direct_st(void) {
    return a9clut_cp_live_ticket()!=0;
}

/* The real-time record qualified the current library activation. Copy
 * only across a stable native application. A future exposure caller must
 * still establish which original Image owns its copy. */
__attribute__((retain)) uint32_t a9clut_cp_read_applied_look(a9clut_cp_selection *out) {
    uint32_t ticket = a9clut_cp_live_ticket();
    a9clut_cp_selection sample;
    if (!ticket || !out || !a9clut_cp_read_selection(&sample) ||
        a9clut_cp_live_ticket()!=ticket) return 0;
    cache_copy(out,&sample,sizeof(sample));
    return ticket;
}

extern uint32_t a9clut_cp_stock_live_style(const void *msg);

/* Two fixed callsites: outer BLX at 0x38E3B6 and embedded 4063 BL at
 * 0x95A290. Never inspect the OSAL prefix of the embedded batch record.
 * The ordinary receiver obtains its sender from payload-12 (0xC86A48);
 * OSAL stores the payload byte count at payload-8 (0xC86CAC). */
static int has_direct_origin(const void *msg, uintptr_t lr) {
    if (!msg || ((uintptr_t)msg & 3u)) return 0;
    if (lr==0x0038e3b9u) {
        const uint32_t *prefix = (const uint32_t *)msg;
        if (prefix[-3]!=A9CLUT_IPC_AP_SRC_ID || prefix[-2]!=A9CLUT_LIVE_ORIGIN_SIZE) return 0;
    } else if (lr!=0x0095a295u) return 0;
    /* The second site is the fixed 4063 subrecord dispatch. It has no OSAL
     * prefix of its own; its tag still must match this activation's serial. */
    const uint8_t *p = (const uint8_t *)msg;
    if (p[0]!=5u || p[2]!=0x2fu || p[3]!=0x40u || p[8]!=0u) return 0;
    uint32_t serial=live_tag_read(p+9);
    return serial && serial==__atomic_load_n(&g_a9clut_cp.active_serial,__ATOMIC_ACQUIRE);
}

uint32_t a9clut_cp_live_style(const void *msg, uintptr_t lr) {
    uint32_t ticket = enter_write();
    int direct = has_direct_origin(msg, lr);
    uint32_t stock = a9clut_cp_stock_live_style(msg);
    leave_write(ticket, direct && stock == 1u);
    return stock;
}

typedef uint32_t (*defaults_fn)(uintptr_t, uintptr_t);

uint32_t a9clut_cp_live_defaults(uintptr_t a0, uintptr_t a1, defaults_fn stock) {
    uint32_t ticket = enter_write();
    uint32_t result = stock(a0, a1);
    leave_write(ticket, 0);
    return result;
}
