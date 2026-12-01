#include "photo_task.h"
#include "cp_engine.h"
#include "cache_common.h"

#define STRIDE 0x6900u
#define DESCRIPTOR 0x343cu
#define INDEX_MASK 511u
#define SERIAL_MAX (UINT32_MAX >> 9)
#define NATIVE_POOL 0x013bf54cu
#define POOL_TOTAL 0x04u
#define POOL_BASE 0x10u
#define TASK_REFS 0x04u
enum { VACANT = 0, VETO_BASE = 1, PENDING_BASE = 0x40, CLAIMED = 0x80 };
_Static_assert(VETO_BASE + P6C_BANKS <= PENDING_BASE, "disjoint task states");
enum { CREATION_OPEN = 1, CREATION_COMPARED, CREATION_SOURCE_OBSERVED, CREATION_TONE_SAMPLED };
#define ALLOC_FRAME 0x38u
#define COMPARE_TO_OUTER 0xa0u
#define SOURCE_TO_OUTER (COMPARE_TO_OUTER - 0x18u)
#define ORDINARY_RETURN 0x004c2c63u
#define INIT_RETURN 0x004c142bu
#define GETTER_RETURN 0x00ba55e1u
_Static_assert(A9PHOTO_MAX_SLOTS <= INDEX_MASK + 1, "ticket index width");

static int book_accessible(const a9photo_book *b) {
#if defined(A9CLUT_PHOTO_TASKS) && defined(A9PHOTO_INLINE_RESEARCH)
    return a9photo_book_accepts(b);
#else
    return b != NULL; /* standalone caller-owned research replay */
#endif
}

static uint32_t native_word(uint32_t address) {
    return *(const volatile uint32_t *)(uintptr_t)address;
}

/* A cell is serial:24 | state:8. A ticket is serial:23 | pool index:9.
 * Atomic transitions retain the serial on return. Exhaustion disables the
 * slot for this CP session instead of making an earlier ticket valid again. */
static int use_pool(a9photo_book *b, uint32_t base, uint32_t count) {
    if (base == b->base && count == b->count) return 1;
    for (uint32_t i = 0; i < b->count; i++)
        if (__atomic_load_n(&b->cell[i], __ATOMIC_ACQUIRE) & 255u) return 0;
    b->base = base;
    b->count = count;
    return 1;
}

static int slot_index(uint32_t base, uint32_t count, uint32_t task, uint32_t *index) {
    if (task < base) return 0;
    uint32_t delta = task - base, i = delta / STRIDE;
    if (i >= count || delta % STRIDE) return 0;
    *index = i;
    return 1;
}

int a9photo_ordinary_creation_begin(a9photo_creation *c, uint32_t sp,
                                    uint32_t lr, uint32_t task) {
    if (!c) return 0;
    c->phase = 0;
    c->look.snapshot_kind = 0;
    c->tone = (a9photo_tone){0, 0, 0xff};
    if (!sp || (sp & 7u) || sp > UINT32_MAX - ALLOC_FRAME ||
        lr != ORDINARY_RETURN || !task || (task & 3u)) return 0;
    c->outer_sp = sp + ALLOC_FRAME;
    c->task = task;
    c->phase = CREATION_OPEN;
    return 1;
}

int a9photo_ordinary_snapshot_observed(a9photo_creation *c,
                                       const a9photo_snapshot_site *s,
                                       const a9photo_snapshot_look *look) {
    if (!c || !s || c->phase != CREATION_OPEN ||
        !s->sp || s->sp > UINT32_MAX - COMPARE_TO_OUTER ||
        s->sp + COMPARE_TO_OUTER != c->outer_sp || s->saved_r4 != c->task ||
        s->lr != GETTER_RETURN || s->saved_lr != GETTER_RETURN ||
        s->init_lr != INIT_RETURN || s->creation_lr != ORDINARY_RETURN) return 0;
    c->request_id = s->r0;
    c->snapshot_id = s->r3;
    c->phase = CREATION_COMPARED;
    if (s->r0 == s->r3 && look && look->snapshot_id == s->r3 &&
        look->snapshot_kind == A9PHOTO_CAPTURE_ST)
        c->look = *look;
    return s->r0 == s->r3;
}

int a9photo_ordinary_source_observed(a9photo_creation *c, uint32_t sp,
                                     uint32_t task, uint32_t refresh) {
    if (!c || c->phase != CREATION_COMPARED || c->task != task ||
        !sp || sp > UINT32_MAX - SOURCE_TO_OUTER || sp + SOURCE_TO_OUTER != c->outer_sp)
        return 0;
    /* The getter has returned. On the native refresh edge the subsequent
     * stores use current CP colors, regardless of the compared capture ID.
     * Never license the original snapshot's recipe on that edge. */
    if (refresh) c->look.snapshot_kind = 0;
    c->phase = CREATION_SOURCE_OBSERVED;
    return 1;
}

int a9photo_ordinary_snapshot_invalidated(a9photo_creation *c, uint32_t sp, uint32_t task) {
    if (!c || !c->phase || c->outer_sp != sp || c->task != task) return 0;
    c->look.snapshot_kind = 0;
    c->phase = 0;
    return 1;
}

int a9photo_ordinary_tone_observed(a9photo_creation *c, uint32_t sp,
                                   uint32_t destination, uint32_t source) {
    if (!c || c->phase != CREATION_SOURCE_OBSERVED || !sp ||
        sp > UINT32_MAX - SOURCE_TO_OUTER || sp + SOURCE_TO_OUTER != c->outer_sp ||
        c->task > UINT32_MAX - 0x20u || destination != c->task + 0x20u ||
        source != 0x017b8348u) return 0;
    c->phase = CREATION_TONE_SAMPLED;
    if (c->look.snapshot_kind != A9PHOTO_CAPTURE_ST) return 0;
    /* One aligned load: contrast, shadows, highlights, fade in memory order.
     * No generation/owner information can be inferred from these values. */
    uint32_t w = native_word(source + 0xaf0u);
    a9photo_tone tone = {(int8_t)(w >> 16), (int8_t)(w >> 8), (uint8_t)(w >> 24)};
    if (tone.highlights < -9 || tone.highlights > 9 ||
        tone.shadows < -9 || tone.shadows > 9 || tone.fade > 9) return 0;
    c->tone = tone;
    return 1;
}

static int pin_published_look(const a9photo_snapshot_look *look, p6c_lease *lease) {
    if (look->bank >= P6C_BANKS || !look->generation ||
        look->source.slot >= A9CLUT_LIBRARY_SLOTS || !look->source.revision) return 0;
    if (p6c_acquire(&g_a9clut_cp.cache, look->bank, look->generation, lease) != P6C_OK)
        return 0;
    const a9clut_bank_payload *bp = a9clut_cp_bank_endpoint(look->bank);
    int matched = bp && bp->strength == look->strength &&
        look->source.revision == g_a9clut_cp.recipe[look->bank].revision &&
        cache_equal(look->source.uuid, g_a9clut_cp.recipe[look->bank].uuid, 16u) &&
        cache_equal(g_a9clut_cp.published_sha[look->bank], look->content_sha256,
                    sizeof(look->content_sha256));
    if (!matched) (void)p6c_release(&g_a9clut_cp.cache, lease);
    return matched;
}

uint32_t a9photo_ordinary_image_acquired(a9photo_book *b, a9photo_creation *c,
                                        uint32_t sp, uint32_t task,
                                        uint32_t image, uint32_t image_task) {
    if (!c || !c->phase || sp != c->outer_sp) return 0;
    int matched = (c->phase == CREATION_SOURCE_OBSERVED || c->phase == CREATION_TONE_SAMPLED) &&
                  c->task == task && c->request_id == c->snapshot_id &&
                  c->look.snapshot_kind == A9PHOTO_CAPTURE_ST &&
                  c->look.snapshot_id == c->snapshot_id;
    c->phase = 0;
    if (!matched || !book_accessible(b) || !image || (image & 3u) || image_task != task ||
        !g_a9clut_cp.initialized) return 0;
    uint32_t base = native_word(NATIVE_POOL + POOL_BASE);
    uint32_t count = native_word(NATIVE_POOL + POOL_TOTAL);
    uint32_t i;
    if (!base || (base & 3u) || !count || count > A9PHOTO_MAX_SLOTS ||
        base > UINT32_MAX - (count * STRIDE - 1u) ||
        !slot_index(base, count, task, &i) ||
        !native_word(task + TASK_REFS)) return 0;
    p6c_lease lease = {0};
    if (!pin_published_look(&c->look, &lease)) return 0;
    if (!use_pool(b, base, count)) goto drop;
    uint32_t pending = PENDING_BASE + c->look.bank;
    uint32_t old = __atomic_load_n(&b->cell[i], __ATOMIC_ACQUIRE);
    uint32_t serial = (old >> 8) + 1u;
    if ((old & 255u) != VACANT || serial > SERIAL_MAX) goto drop;
    if (!__atomic_compare_exchange_n(&b->cell[i], &old, (serial << 8) | CLAIMED, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) goto drop;
    /* Same bank can be selected from several library slots. Only the slot
     * varies independently of the held publication. A failed duplicate
     * registration must not overwrite it. Native creation owns the task. */
    b->library_slot[i] = (uint8_t)c->look.source.slot;
    b->tone[i] = c->tone;
    __atomic_store_n(&b->cell[i], (serial << 8) | pending, __ATOMIC_RELEASE);
    /* Transfer the pin to the cell. Both pending and bound tags identify
     * its slot; the pinned generation cannot be recycled before return. */
    return (serial << 9) | i;
drop:
    (void)p6c_release(&g_a9clut_cp.cache, &lease);
    return 0;
}

static int valid(const a9photo_book *b, uint32_t t) {
    return book_accessible(b) && (t >> 9) && (t & INDEX_MASK) < b->count;
}

static int matches(const a9photo_book *b, uint32_t t, uint32_t address, uint32_t offset) {
    return valid(b, t) && address == b->base + (t & INDEX_MASK) * STRIDE + offset;
}

int a9photo_bind_st(a9photo_book *b, uint32_t t, uint32_t task) {
    if (!matches(b, t, task, 0)) return 0;
    uint32_t *cell = &b->cell[t & INDEX_MASK];
    uint32_t old = __atomic_load_n(cell, __ATOMIC_ACQUIRE), tag = old & 255u;
    if ((old >> 8) != (t >> 9)) return 0;
    if (tag < PENDING_BASE || tag >= PENDING_BASE + P6C_BANKS) return 0;
    /* These native task fields survive a subsequent global selection.
     * They can contradict ST but cannot prove it (a native custom slot
     * based on ST can also encode mode zero). Keep the external proof. */
    uint32_t bank = tag - PENDING_BASE;
    int eligible = native_word(task + 0x138u) == 0u && native_word(task + 0x144u) <= 1u;
    uint32_t next = eligible ? a9clut_bank_to_marker(bank) : VETO_BASE + bank;
    return __atomic_compare_exchange_n(cell, &old, (old & ~255u) | next, 0,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) && eligible;
}

/* The Image owns the selected endpoint at every strength. Its actual
 * strength is distinct from whether every table is ready for the ISP. */
static const a9clut_bank_payload *endpoint(const a9photo_book *b, uint32_t t) {
    uint32_t w = __atomic_load_n(&b->cell[t & INDEX_MASK], __ATOMIC_ACQUIRE);
    uint32_t marker = w & 255u;
    if ((w >> 8) != (t >> 9) || !a9clut_is_custom_marker(marker)) return 0;
    /* Published payloads (also their embedded grids) are immutable until CP
     * reset. Their release publication happens-before binding this ticket. */
    return a9clut_cp_bank_endpoint(a9clut_marker_to_bank(marker));
}

static const a9clut_bank_payload *payload(const a9photo_book *b, uint32_t t) {
    const a9clut_bank_payload *bp = endpoint(b, t);
    return bp && !bp->deferred_strength ? bp : 0;
}

const a9clut_bank_payload *a9photo_lookup(const a9photo_book *b, uint32_t t, uint32_t d) {
    return matches(b, t, d, DESCRIPTOR) ? payload(b, t) : 0;
}

int a9photo_read_tone(const a9photo_book *b, uint32_t t, uint32_t task, a9photo_tone *out) {
    if (!out || !matches(b, t, task, 0) || !endpoint(b, t)) return 0;
    a9photo_tone tone = b->tone[t & INDEX_MASK];
    if (tone.fade == 0xff) return 0;
    *out = tone;
    return 1;
}

int a9photo_read_selection(const a9photo_book *b, uint32_t t, uint32_t task,
                           a9clut_cp_selection *out) {
    if (!out || !matches(b, t, task, 0)) return 0;
    uint32_t i = t & INDEX_MASK;
    uint32_t w = __atomic_load_n(&b->cell[i], __ATOMIC_ACQUIRE);
    if ((w >> 8) != (t >> 9) || !a9clut_is_custom_marker(w & 255u)) return 0;
    uint32_t bank = a9clut_marker_to_bank(w & 255u);
    const a9clut_bank_payload *bp = a9clut_cp_bank_endpoint(bank);
    if (!bp) return 0;
    out->generation = g_a9clut_cp.cache.bank[bank].generation;
    out->bank = bank;
    out->strength = bp->strength;
    cache_copy(out->content_sha256, g_a9clut_cp.published_sha[bank], 32u);
    out->source.slot = b->library_slot[i];
    out->source.revision = g_a9clut_cp.recipe[bank].revision;
    cache_copy(out->source.uuid, g_a9clut_cp.recipe[bank].uuid, 16u);
    return 1;
}

int a9photo_pqd_sources(const a9photo_book *b, uint32_t t, uint32_t p, const uint8_t *sources[7]) {
    if (!sources || !matches(b, t, p, 0x20u)) return 0;
    const a9clut_bank_payload *bp = payload(b, t);
    if (!bp) return 0;
    for (unsigned i = 0; i < 7; i++) sources[i] = bp->photo_gamma[i];
    return 1;
}

int a9photo_direct_gamma(const a9photo_book *b, uint32_t t, uint32_t task,
                         const a9photo_direct_input *in, a9photo_direct_output *out) {
    if (!out || !in || !in->record || !in->y || !in->segments || in->column >= 7 ||
        !matches(b,t,task,0)) return 0;
    const a9clut_bank_payload *bp = endpoint(b,t);
    /* A globally premixed partial bank no longer holds the author endpoint. */
    if (!bp || (!bp->deferred_strength && bp->strength != 100u)) return 0;
    if (!cache_equal(in->record,in->y,129u*sizeof(*in->y))) return 0;
    for (unsigned i=0; i<12; ++i)
        if (in->segments[i] != in->record[516u+i]) return 0;
    if (!a9clut_mix_photo_gamma_record(out->curve,in->record,bp->photo_gamma[in->column],
                                       bp->strength,in->column)) return 0;
    for (unsigned i=0; i<12; ++i) out->segments[i] = out->curve[516u+i];
    return 1;
}

int a9photo_before_final_return(a9photo_book *b, uint32_t task) {
    uint32_t i;
    if (!book_accessible(b) || !slot_index(b->base, b->count, task, &i) ||
        b->base != native_word(NATIVE_POOL + POOL_BASE) ||
        b->count != native_word(NATIVE_POOL + POOL_TOTAL) ||
        native_word(task + TASK_REFS)) return 0;
    uint32_t *cell = &b->cell[i];
    uint32_t old = __atomic_load_n(cell, __ATOMIC_ACQUIRE);
    uint32_t serial = old >> 8;
    while ((old >> 8) == serial) {
        uint32_t tag = old & 255u, bank;
        if (tag >= PENDING_BASE && tag < PENDING_BASE + P6C_BANKS)
            bank = tag - PENDING_BASE;
        else if (tag >= VETO_BASE && tag < VETO_BASE + P6C_BANKS)
            bank = tag - VETO_BASE;
        else if (a9clut_is_custom_marker(tag))
            bank = a9clut_marker_to_bank(tag);
        else return 0;
        if (__atomic_compare_exchange_n(cell, &old, old & ~255u, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            p6c_drop_owned(&g_a9clut_cp.cache, bank);
            return 1;
        }
    }
    return 0;
}

int a9photo_write_cc1(const a9photo_book *b, uint32_t t, uint32_t *a,
                      const uint32_t *table_b, int16_t out[24]) {
    if (!a || !table_b || !out || !matches(b, t, table_b[2], DESCRIPTOR + 0x24u)) return 0;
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
    if (!a || !source || !matches(b, t, a[1], DESCRIPTOR)) return 0;
    /* Both grid arrays are scaled on publication, including deferred banks. */
    const a9clut_bank_payload *bp = endpoint(b, t);
    if (!bp) return 0;
    *source = bp->has_grid ? bp->photo_grid : 0;
    return 1;
}

/* DevIPParallel owns the Image's pool reference until its synchronous color
 * calls return. Only those callers may infer the current occupation from
 * A[1]. A descriptor retained by an asynchronous callback is not an owner. */
static uint32_t held_develop_ticket(const a9photo_book *b, const uint32_t *a) {
    uint32_t i;
    if (!book_accessible(b) || !a || a[1] < DESCRIPTOR ||
        !slot_index(b->base, b->count, a[1] - DESCRIPTOR, &i)) return 0;
    uint32_t w = __atomic_load_n(&b->cell[i], __ATOMIC_ACQUIRE);
    if (!a9clut_is_custom_marker(w & 255u)) return 0;
    return ((w >> 8) << 9) | i;
}

int a9photo_develop_cc1(const a9photo_book *b, uint32_t *a, const uint32_t *table_b,
                        int16_t out[24]) {
    uint32_t t = held_develop_ticket(b,a);
    return t && a9photo_write_cc1(b,t,a,table_b,out);
}

int a9photo_develop_matrix(const a9photo_book *b, const uint32_t *a,
                           uint32_t group, int16_t out[27]) {
    uint32_t t = held_develop_ticket(b,a);
    return t && a9photo_write_matrix(b,t,a,group,out);
}

int a9photo_develop_observed_cc1(const a9photo_book *b, const uint32_t *a,
        const uint32_t *table_b, const a9photo_cc1_input *in, int16_t out[24]) {
    uint32_t t = held_develop_ticket(b, a);
    if (!t || !table_b || !matches(b,t,table_b[2],DESCRIPTOR+0x24u) ||
        !out || !in || !in->raw || !in->delta || !in->expanded) return 0;
    const a9clut_bank_payload *bp = endpoint(b,t);
    if (!bp || (!bp->deferred_strength && bp->strength != 100u)) return 0;
    for (unsigned i=0; i<8; ++i) {
        int16_t v = (int16_t)(in->raw[i] + in->delta[i]);
        if (in->expanded[i] != v || in->expanded[i+8] != (int16_t)(v+in->raw[i+8]) ||
            in->expanded[i+16] != (int16_t)(v+in->raw[i+16])) return 0;
    }
    int16_t mixed[24];
    if (!a9clut_mix_photo_cc1(mixed,in->raw,bp->photo_cc1,bp->strength)) return 0;
    for (unsigned i=0; i<8; ++i) {
        int16_t v = (int16_t)(mixed[i] + in->delta[i]);
        out[i] = v;
        out[i+8] = (int16_t)(v+mixed[i+8]);
        out[i+16] = (int16_t)(v+mixed[i+16]);
    }
    return 1;
}

int a9photo_develop_observed_matrix(const a9photo_book *b, const uint32_t *a,
        uint32_t group, const a9photo_matrix_input *in, int16_t out[27]) {
    uint32_t t=held_develop_ticket(b,a);
    if (!t || !in || in->family>255u || in->terms!=(in->family<0x20u ? 288u : 18u)) return 0;
    const a9clut_bank_payload *bp=endpoint(b,t);
    if (!bp || (!bp->deferred_strength && bp->strength!=100u)) return 0;
    const uint16_t *diagonal=(const uint16_t *)(uintptr_t)(a[1]+0x1a0u);
    return a9clut_mix_photo_matrix(in->factory,in->terms,bp->photo_blk13,diagonal,group,
                                    bp->strength,in->observed,out);
}

int a9photo_develop_grid(const a9photo_book *b, const uint32_t *a,
                         const int8_t **source) {
    uint32_t t = held_develop_ticket(b,a);
    return t && a9photo_grid_source(b,t,a,source);
}
