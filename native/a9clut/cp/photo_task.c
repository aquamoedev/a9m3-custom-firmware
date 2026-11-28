#include "photo_task.h"
#include "cp_engine.h"

#define STRIDE 0x6900u
#define DESCRIPTOR 0x343cu
#define INDEX_MASK 511u
#define SERIAL_MAX (UINT32_MAX >> 9)
enum { VACANT = 0, UNBOUND = 1, STOCK = 2, PENDING_STOCK = 3, PENDING_BASE = 0x40 };
_Static_assert(A9PHOTO_MAX_SLOTS <= INDEX_MASK + 1, "ticket index width");

/* A cell is serial:24 | state:8. A ticket is serial:23 | pool index:9.
 * Atomic transitions retain the serial on return. Exhaustion disables the
 * slot for this CP session instead of making an earlier ticket valid again. */
int a9photo_configure(a9photo_book *b, uint32_t base, uint32_t count) {
    if (!b || count > A9PHOTO_MAX_SLOTS || ((base == 0) != (count == 0)) ||
        (count && ((base & 3u) || base > UINT32_MAX - (count * STRIDE - 1u)))) return 0;
    for (uint32_t i = 0; i < b->count; i++)
        if (__atomic_load_n(&b->cell[i], __ATOMIC_ACQUIRE) & 255u) return 0;
    b->base = base;
    b->count = count;
    return 1;
}

static int pool_index(const a9photo_book *b, uint32_t task, uint32_t *index) {
    if (!b || task < b->base) return 0;
    uint32_t delta = task - b->base, i = delta / STRIDE;
    if (i >= b->count || delta % STRIDE) return 0;
    *index = i;
    return 1;
}

uint32_t a9photo_take(a9photo_book *b, uint32_t task) {
    uint32_t i;
    if (!pool_index(b,task,&i)) return 0;
    uint32_t old = __atomic_load_n(&b->cell[i], __ATOMIC_ACQUIRE);
    uint32_t serial = (old >> 8) + 1u;
    if ((old & 255u) != VACANT || serial > SERIAL_MAX) return 0;
    uint32_t next = (serial << 8) | UNBOUND;
    if (!__atomic_compare_exchange_n(&b->cell[i], &old, next, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return 0;
    return (serial << 9) | i;
}

static int valid(const a9photo_book *b, uint32_t t) {
    return b && (t >> 9) && (t & INDEX_MASK) < b->count;
}

static int matches(const a9photo_book *b, uint32_t t, uint32_t address, uint32_t offset) {
    return valid(b, t) && address == b->base + (t & INDEX_MASK) * STRIDE + offset;
}

int a9photo_created(a9photo_book *b, uint32_t t, uint32_t task) {
    if (!matches(b, t, task, 0) || !g_a9clut_cp.initialized) return 0;
    uint32_t marker = __atomic_load_n(&g_a9clut_cp.active_marker, __ATOMIC_ACQUIRE);
    if (marker && !a9clut_is_custom_marker(marker)) return 0;
    uint32_t pending = marker ? PENDING_BASE + a9clut_marker_to_bank(marker) : PENDING_STOCK;
    uint32_t serial = (t >> 9) << 8, expected = serial | UNBOUND;
    return __atomic_compare_exchange_n(&b->cell[t & INDEX_MASK], &expected,
                                      serial | pending, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

int a9photo_bind_st(a9photo_book *b, uint32_t t, uint32_t task) {
    if (!matches(b, t, task, 0)) return 0;
    uint32_t *cell = &b->cell[t & INDEX_MASK];
    uint32_t old = __atomic_load_n(cell, __ATOMIC_ACQUIRE), tag = old & 255u;
    if ((old >> 8) != (t >> 9)) return 0;
    uint32_t next;
    if (tag == PENDING_STOCK) next = STOCK;
    else if (tag >= PENDING_BASE && tag < PENDING_BASE + P6C_BANKS)
        next = a9clut_bank_to_marker(tag - PENDING_BASE);
    else return 0;
    return __atomic_compare_exchange_n(cell, &old, (old & ~255u) | next, 0,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

static const a9clut_bank_payload *payload(const a9photo_book *b, uint32_t t) {
    uint32_t w = __atomic_load_n(&b->cell[t & INDEX_MASK], __ATOMIC_ACQUIRE);
    uint32_t marker = w & 255u;
    if ((w >> 8) != (t >> 9) || !a9clut_is_custom_marker(marker)) return 0;
    /* Published payloads (also their embedded grids) are immutable until CP
     * reset. Their release publication happens-before binding this ticket. */
    return g_a9clut_cp.bank_pool[a9clut_marker_to_bank(marker)];
}

const a9clut_bank_payload *a9photo_lookup(const a9photo_book *b, uint32_t t, uint32_t d) {
    return matches(b, t, d, DESCRIPTOR) ? payload(b, t) : 0;
}

int a9photo_pqd_sources(const a9photo_book *b, uint32_t t, uint32_t p, const uint8_t *sources[7]) {
    if (!sources || !matches(b, t, p, 0x20u)) return 0;
    const a9clut_bank_payload *bp = payload(b, t);
    if (!bp) return 0;
    for (unsigned i = 0; i < 7; i++) sources[i] = bp->photo_gamma[i];
    return 1;
}

int a9photo_return(a9photo_book *b, uint32_t t) {
    if (!valid(b, t)) return 0;
    uint32_t *cell = &b->cell[t & INDEX_MASK];
    uint32_t old = __atomic_load_n(cell, __ATOMIC_ACQUIRE);
    while ((old >> 8) == (t >> 9) && (old & 255u) != VACANT)
        if (__atomic_compare_exchange_n(cell, &old, old & ~255u, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return 1;
    return 0;
}

int a9photo_write_cc1(const a9photo_book *b, uint32_t t, uint32_t *a, int16_t out[24]) {
    if (!a || !out) return 0;
    const a9clut_bank_payload *p = a9photo_lookup(b, t, a[1]);
    if (!p) return 0;
    a9clut_cp_expand_cc1(out, p->photo_cc1, a);
    return 1;
}

int a9photo_write_matrix(const a9photo_book *b, uint32_t t, const uint32_t *a,
                         uint32_t group, int16_t out[27]) {
    if (!a || !out) return 0;
    const a9clut_bank_payload *bp = a9photo_lookup(b, t, a[1]);
    if (!bp) return 0;
    const uint8_t *d = (const uint8_t *)(uintptr_t)a[1];
    return a9clut_expand_matrix(bp, 0, group, (const uint16_t *)(d+0x1a0u), out);
}

int a9photo_grid_source(const a9photo_book *b, uint32_t t, const uint32_t *a,
                        const int8_t **source) {
    if (!a || !source) return 0;
    const a9clut_bank_payload *bp = a9photo_lookup(b, t, a[1]);
    if (!bp) return 0;
    *source = bp->has_grid ? bp->photo_grid : 0;
    return 1;
}

/* DevIPParallel owns the Image's pool reference until its synchronous color
 * calls return. Only those callers may infer the current occupation from
 * A[1]. A descriptor retained by an asynchronous callback is not an owner. */
static uint32_t held_develop_ticket(const a9photo_book *b, const uint32_t *a) {
    uint32_t i;
    if (!a || a[1] < DESCRIPTOR || !pool_index(b,a[1]-DESCRIPTOR,&i)) return 0;
    uint32_t w = __atomic_load_n(&b->cell[i], __ATOMIC_ACQUIRE);
    if (!a9clut_is_custom_marker(w & 255u)) return 0;
    return ((w >> 8) << 9) | i;
}

int a9photo_develop_cc1(const a9photo_book *b, uint32_t *a, int16_t out[24]) {
    uint32_t t = held_develop_ticket(b,a);
    return t && a9photo_write_cc1(b,t,a,out);
}

int a9photo_develop_matrix(const a9photo_book *b, const uint32_t *a,
                           uint32_t group, int16_t out[27]) {
    uint32_t t = held_develop_ticket(b,a);
    return t && a9photo_write_matrix(b,t,a,group,out);
}

int a9photo_develop_grid(const a9photo_book *b, const uint32_t *a,
                         const int8_t **source) {
    uint32_t t = held_develop_ticket(b,a);
    return t && a9photo_grid_source(b,t,a,source);
}
