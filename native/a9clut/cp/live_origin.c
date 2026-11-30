#include "live_origin.h"
#include "a9clut_abi.h"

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

__attribute__((retain)) int a9clut_cp_live_direct_st(void) {
    uint32_t state = __atomic_load_n(&live_state, __ATOMIC_ACQUIRE);
    if ((state & 0xffu) != ELIGIBLE) return 0;
    const volatile uint32_t *raw =
        (const volatile uint32_t *)(uintptr_t)(A9CLUT_CP_PROP_STATE_BASE + 0xAECu);
    return *raw == 0u && state == __atomic_load_n(&live_state, __ATOMIC_ACQUIRE);
}

extern uint32_t a9clut_cp_stock_live_style(const void *msg);

/* Only this stock LR denotes the outer dispatcher's BLX at 0x38E3B6.
 * In particular, do not inspect the OSAL prefix of a 0x4063 batch record.
 * The ordinary receiver obtains its sender from payload-12 (0xC86A48);
 * OSAL stores the payload byte count at payload-8 (0xC86CAC). */
static int has_direct_origin(const void *msg, uintptr_t lr) {
    if (lr != 0x0038e3b9u || !msg || ((uintptr_t)msg & 3u)) return 0;
    const uint32_t *prefix = (const uint32_t *)msg;
    if (prefix[-3] != A9CLUT_IPC_AP_SRC_ID || prefix[-2] != A9CLUT_LIVE_ORIGIN_SIZE)
        return 0;
    const uint8_t *p = (const uint8_t *)msg;
    return p[0] == 5u && p[2] == 0x2fu && p[3] == 0x40u && p[8] == 0u &&
           p[9] == A9CLUT_LIVE_ORIGIN_TAG0 && p[10] == A9CLUT_LIVE_ORIGIN_TAG1 &&
           p[11] == A9CLUT_LIVE_ORIGIN_TAG2;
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
