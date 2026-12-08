#include "p4_library.h"
#include "a9clut_proto.h"
#include "cache_common.h"
#include <stddef.h>
#include <stdint.h>

/* ============================================================================
 * Freestanding C11 16-Slot Dual-Index Transactional LUT Library
 * Zero libc / heap dependencies. Integrates directly with lut_cache.c (C00..C63.BIN).
 * ============================================================================ */

static void l_zero(void *p, size_t n) {
    uint8_t *b = (uint8_t *)p;
    while (n--) *b++ = 0;
}
static size_t l_strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static int is_canceled(p4l_context *c) {
    return __atomic_load_n(&c->cancel, __ATOMIC_ACQUIRE) ||
           (c->io.canceled && c->io.canceled(c->io.opaque));
}

static int32_t begin_op(p4l_context *c, uint32_t stage) {
    if (!c) return P4L_ARGUMENT;
    uint32_t exp = 0;
    if (!__atomic_compare_exchange_n(&c->busy, &exp, 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return P4L_BUSY;
    c->stage = stage;
    c->error = P4L_OK;
    return P4L_OK;
}
static int32_t end_op(p4l_context *c, int32_t rc) {
    c->error = rc;
    c->stage = (rc == P4L_OK || rc == P4L_NOOP) ? P4L_DONE : P4L_FAILED;
    __atomic_store_n(&c->busy, 0u, __ATOMIC_RELEASE);
    return rc;
}

/* ---------- p6_settings Validation & Reset ---------- */
/* delta[8] stores signed per-slot offsets relative to author defaults (clamped
 * to native ranges when applied). Valid delta bounds cover full range swings. */
static const int16_t P6_DELTA_LO[8] = { -18, -18, -18, -9, -18, -9, -4, -9 };
static const int16_t P6_DELTA_HI[8] = {  18,  18,  18,  9,  18,  9,  4,  9 };

int32_t p6_settings_valid(const p6_settings *s) {
    if (!s || s->reserved != 0u) return 0;
    if (!p6_strength_valid(s->strength)) return 0;
    for (uint32_t i = 0; i < 8u; i++) {
        if (s->delta[i] < P6_DELTA_LO[i] || s->delta[i] > P6_DELTA_HI[i]) return 0;
    }
    return 1;
}

void p6_settings_reset(p6_settings *s) {
    if (!s) return;
    l_zero(s, sizeof(*s));
    s->strength = 100u;
}

/* ---------- Path Builders ---------- */
static void make_record_path(char out[64], uint32_t rec) {
    char *p = out;
    const char *s = P4L_INTERNAL_DIR;
    while (*s) *p++ = *s++;
    *p++ = '/';
    *p++ = 'L';
    *p++ = (char)('0' + (rec / 10u));
    *p++ = (char)('0' + (rec % 10u));
    s = ".JSON";
    while ((*p++ = *s++)) {}
}

static void make_cache_path(char out[64], uint32_t rec) {
    char *p = out;
    const char *s = P4L_INTERNAL_DIR;
    while (*s) *p++ = *s++;
    *p++ = '/';
    *p++ = 'C';
    *p++ = (char)('0' + (rec / 10u));
    *p++ = (char)('0' + (rec % 10u));
    s = ".BIN";
    while ((*p++ = *s++)) {}
}

static void make_index_path(char out[64], uint32_t which) {
    char *p = out;
    const char *s = P4L_INTERNAL_DIR;
    while (*s) *p++ = *s++;
    *p++ = '/';
    *p++ = 'I'; *p++ = 'D'; *p++ = 'X';
    *p++ = (char)('0' + (which & 1u));
    s = ".BIN";
    while ((*p++ = *s++)) {}
}

static int make_card_path(const uint8_t card_row[112], const char *filename, char out[128]) {
    uint32_t status = 0;
    cache_copy(&status, card_row + 0x1cu, 4u);
    char letter = (char)card_row[0x19u];
    if ((status != 3u && status != 9u) || letter < 'A' || letter > 'Z') return 0;
    char *p = out;
    *p++ = letter;
    const char *dir = P4L_CARD_DIR;
    while (*dir) *p++ = *dir++;
    if (filename) {
        size_t fl = l_strlen(filename);
        if ((size_t)(p - out) + fl >= 128u) return 0;
        while (*filename) *p++ = *filename++;
    }
    *p = 0;
    return 1;
}

/* Validate SD JSON filename: 5..63 UTF-8 bytes, no leading '.', no '/' or '\', ends with .json (case-insensitive). */
static int valid_json_filename(const char *name) {
    size_t n = l_strlen(name);
    if (n < 6u || n > 63u) return 0;
    if (name[0] == '.') return 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t ch = (uint8_t)name[i];
        if (ch < 0x20u || ch == '/' || ch == '\\' || ch == ':' || ch == '*' || ch == '?') return 0;
    }
    return name[n-5] == '.' &&
           ((name[n-4] | 32) == 'j') &&
           ((name[n-3] | 32) == 's') &&
           ((name[n-2] | 32) == 'o') &&
           ((name[n-1] | 32) == 'n');
}

/* ---------- Low-Level Bounded File IO ---------- */
static int32_t read_entire_file(p4l_context *c, const char *path, uint8_t *buf, uint32_t cap, uint32_t *out_len) {
    uint64_t fd = 0;
    if (is_canceled(c)) return P4L_CANCELED;
    int32_t opened = c->io.open(c->io.opaque, path, P4L_READ, &fd);
    if (opened != 0) return opened == P4L_NOTFOUND ? P4L_NOTFOUND : P4L_IO;
    uint32_t total = 0;
    int32_t rc = P4L_OK;
    for (;;) {
        if (is_canceled(c)) { rc = P4L_CANCELED; break; }
        uint32_t room = cap - total;
        uint32_t got = 0;
        if (room == 0u) {
            /* Check EOF: if 1 more byte exists, file exceeds cap */
            uint8_t extra = 0;
            if (c->io.read(c->io.opaque, fd, &extra, 1u, &got) != 0) { rc = P4L_IO; break; }
            if (got != 0u) { rc = P4L_LIMIT; break; }
            break;
        }
        if (c->io.read(c->io.opaque, fd, buf + total, room, &got) != 0 || got > room) {
            rc = P4L_IO;
            break;
        }
        if (got == 0u) break;
        total += got;
    }
    if (c->io.close(c->io.opaque, fd) != 0 && rc == P4L_OK) rc = P4L_IO;
    if (rc == P4L_OK) *out_len = total;
    return rc;
}

static int32_t write_and_sync_file(p4l_context *c, const char *path, uint32_t mode,
                                   const uint8_t *buf, uint32_t len) {
    uint64_t fd = 0;
    if (is_canceled(c)) return P4L_CANCELED;
    if (c->io.open(c->io.opaque, path, mode, &fd) != 0) return P4L_IO;
    uint32_t off = 0;
    int32_t rc = P4L_OK;
    while (off < len) {
        if (is_canceled(c)) { rc = P4L_CANCELED; break; }
        uint32_t wrote = 0;
        if (c->io.write(c->io.opaque, fd, buf + off, len - off, &wrote) != 0 || wrote == 0u || wrote > len - off) {
            rc = P4L_IO;
            break;
        }
        off += wrote;
    }
    if (rc == P4L_OK && c->io.sync(c->io.opaque, fd) != 0) rc = P4L_IO;
    if (c->io.close(c->io.opaque, fd) != 0 && rc == P4L_OK) rc = P4L_IO;
    if (rc == P4L_OK && c->io.dirsync(c->io.opaque) != 0) rc = P4L_IO;
    return rc;
}

/* ---------- Identity & Snapshot Helpers ---------- */
static int id_equal(const p4l_identity *a, const p4l_identity *b) {
    return cache_equal(a, b, (uint32_t)sizeof(*a));
}
static int uuid_equal(const uint8_t a[16], const uint8_t b[16]) {
    return cache_equal(a, b, 16u);
}
static void identity_from_result(p4l_identity *id, const p4_json_result *r) {
    cache_copy(id, r, (uint32_t)sizeof(*id));
}

static uint64_t snapshot_record_bitmap(const p4l_snapshot *s) {
    uint64_t bm = 0;
    for (uint32_t i = 0; i < P4L_SLOTS; i++) {
        if ((s->mask & (1u << i)) && s->slot[i].record < P4L_RECORDS)
            bm |= (1ULL << s->slot[i].record);
        if ((s->pending_mask & (1u << i)) && s->pending[i].record < P4L_RECORDS)
            bm |= (1ULL << s->pending[i].record);
    }
    for (uint32_t i = 0; i < P4L_PINS; i++) {
        if ((s->pin_mask & (1u << i)) && s->pin[i].record < P4L_RECORDS)
            bm |= (1ULL << s->pin[i].record);
    }
    return bm;
}

static const p4l_entry *find_entry_by_id(const p4l_snapshot *s, const p4l_identity *id) {
    for (uint32_t i = 0; i < P4L_SLOTS; i++) {
        if ((s->mask & (1u << i)) && id_equal(&s->slot[i].id, id)) return &s->slot[i];
    }
    for (uint32_t i = 0; i < P4L_SLOTS; i++) {
        if ((s->pending_mask & (1u << i)) && id_equal(&s->pending[i].id, id)) return &s->pending[i];
    }
    for (uint32_t i = 0; i < P4L_PINS; i++) {
        if ((s->pin_mask & (1u << i)) && id_equal(&s->pin[i].id, id)) return &s->pin[i];
    }
    return NULL;
}

static int id_is_protected(const p4l_snapshot *s, const p4l_identity *id) {
    for (uint32_t i = 0; i < P4L_PINS; i++) {
        if ((s->pin_mask & (1u << i)) && id_equal(&s->pin[i].id, id)) return 1;
    }
    if (s->committed_slot < P4L_SLOTS && id_equal(&s->committed, id)) return 1;
    return 0;
}

/* ---------- Dual-Index Wire Format (fits inside c->wire[6144]) ---------- */
typedef struct {
    uint8_t      magic[8];       /* "A9LIDX02" */
    uint32_t     selection_abi;  /* P4L_SELECTION_ABI */
    uint32_t     snapshot_bytes; /* sizeof(p4l_snapshot) */
    uint32_t     crc32;          /* CRC of header[0..16) + snapshot */
    uint32_t     reserved;
    p4l_snapshot snap;
} p4l_index_wire;

_Static_assert(sizeof(p4l_index_wire) <= 6144u, "Dual-index wire image must fit inside c->wire[6144]");

static int snapshot_sane(const p4l_snapshot *s) {
    if (s->mask & ~((1u << P4L_SLOTS) - 1u)) return 0;
    if (s->pending_mask & ~((1u << P4L_SLOTS) - 1u)) return 0;
    if (s->pin_mask & ~((1u << P4L_PINS) - 1u)) return 0;
    for (uint32_t i = 0; i < P4L_SLOTS; i++) {
        if ((s->mask & (1u << i)) && (s->slot[i].record >= P4L_RECORDS || s->slot[i].bytes == 0u || s->slot[i].bytes > P4_JSON_MAX_BYTES))
            return 0;
        if ((s->pending_mask & (1u << i)) && (s->pending[i].record >= P4L_RECORDS || s->pending[i].bytes == 0u || s->pending[i].bytes > P4_JSON_MAX_BYTES))
            return 0;
        if (!p6_settings_valid(&s->settings[i])) return 0;
    }
    for (uint32_t i = 0; i < P4L_PINS; i++) {
        if ((s->pin_mask & (1u << i)) && (s->pin[i].record >= P4L_RECORDS || s->pin[i].bytes == 0u || s->pin[i].bytes > P4_JSON_MAX_BYTES))
            return 0;
    }
    if (s->committed_slot != P4L_OFF_SLOT) {
        if (s->committed_slot >= P4L_SLOTS) return 0;
        if (!(s->mask & (1u << s->committed_slot))) return 0;
        if (!id_equal(&s->committed, &s->slot[s->committed_slot].id)) return 0;
        if (!(s->pin_mask & 1u) || !id_equal(&s->pin[0].id, &s->committed)) return 0;
    }
    return 1;
}

static int32_t read_index_copy(p4l_context *c, uint32_t which, p4l_snapshot *out) {
    char path[64];
    uint32_t got = 0;
    make_index_path(path, which);
    int32_t rc = read_entire_file(c, path, c->wire, (uint32_t)sizeof(c->wire), &got);
    if (rc != P4L_OK) return rc == P4L_LIMIT ? P4L_FORMAT : rc;
    if (got != (uint32_t)sizeof(p4l_index_wire)) return P4L_FORMAT;
    const p4l_index_wire *w = (const p4l_index_wire *)c->wire;
    if (!cache_equal(w->magic, "A9LIDX02", 8u) ||
        w->selection_abi != P4L_SELECTION_ABI ||
        w->snapshot_bytes != (uint32_t)sizeof(p4l_snapshot) ||
        w->reserved != 0u)
        return P4L_FORMAT;
    uint32_t calc = cache_crc_pair(w, (uint32_t)offsetof(p4l_index_wire, crc32),
                                   &w->snap, (uint32_t)sizeof(w->snap));
    if (calc != w->crc32) return P4L_FORMAT;
    if (!snapshot_sane(&w->snap)) return P4L_FORMAT;
    *out = w->snap;
    return P4L_OK;
}

/* Commit next snapshot to the NON-CURRENT index file (dual-index ping-pong). */
static int32_t commit_index_tx(p4l_context *c, const p4l_snapshot *next) {
    uint32_t target = (c->selected_index ^ 1u) & 1u;
    p4l_index_wire *w = (p4l_index_wire *)c->wire;
    l_zero(w, sizeof(*w));
    cache_copy(w->magic, "A9LIDX02", 8u);
    w->selection_abi = P4L_SELECTION_ABI;
    w->snapshot_bytes = (uint32_t)sizeof(p4l_snapshot);
    w->snap = *next;
    w->snap.generation = c->current.generation + 1u;
    if (w->snap.generation == 0u) w->snap.generation = 1u;
    w->crc32 = cache_crc_pair(w, (uint32_t)offsetof(p4l_index_wire, crc32),
                              &w->snap, (uint32_t)sizeof(w->snap));

    char path[64];
    make_index_path(path, target);
    int32_t rc = write_and_sync_file(c, path, P4L_REPLACE, c->wire, (uint32_t)sizeof(*w));
    if (rc != P4L_OK) {
        c->ready = 0u; /* Must re-recover if index write outcome uncertain */
        return (rc == P4L_CANCELED) ? P4L_CANCELED : P4L_UNCERTAIN;
    }
    c->selected_index = target;
    c->index[target] = w->snap;
    c->index_valid[target] = 1u;
    c->current = w->snap;
    return P4L_OK;
}

static void gc_records(p4l_context *c, uint64_t discarded) {
    if (!discarded) return;
    for (uint32_t r = 0; r < P4L_RECORDS; r++) {
        if (discarded & (1ULL << r)) {
            char path[64];
            make_record_path(path, r);
            (void)c->io.remove(c->io.opaque, path);
            make_cache_path(path, r);
            (void)c->io.remove(c->io.opaque, path);
        }
    }
}

static void gc_unreferenced_records(p4l_context *c) {
    gc_records(c, ~snapshot_record_bitmap(&c->current));
}

/* ---------- Persistent Cache Hooks (called by lut_cache.c) ---------- */
int32_t lut_read_original(p4l_context *c, const p4l_entry *e) {
    char path[64];
    uint32_t got = 0;
    if (!c || !e || e->record >= P4L_RECORDS) return P4L_ARGUMENT;
    make_record_path(path, e->record);
    int32_t rc = read_entire_file(c, path, c->json, P4_JSON_MAX_BYTES, &got);
    if (rc != P4L_OK) return rc;
    if (got != e->bytes) return P4L_FORMAT;
    if (p4_json_compile(c->json, got, c->parser, sizeof(c->parser), &c->compiled) != P4J_OK)
        return P4L_FORMAT;
    p4l_identity check;
    identity_from_result(&check, &c->compiled);
    if (!id_equal(&check, &e->id)) return P4L_FORMAT;
    return P4L_OK;
}

int32_t lut_verify_original(p4l_context *c, const p4l_entry *e) {
    return lut_read_original(c, e);
}

/* ---------- Public Library API ---------- */
uint32_t p4_library_context_bytes(void) {
    return (uint32_t)sizeof(p4l_context);
}

int32_t p4_library_init(p4l_context *c, const p4l_ports *ports) {
    if (!c || !ports || !ports->snapshot || !ports->list || !ports->open ||
        !ports->read || !ports->write || !ports->sync || !ports->close ||
        !ports->remove || !ports->prepare || !ports->dirsync)
        return P4L_ARGUMENT;
    l_zero(c, sizeof(*c));
    c->io = *ports;
    c->current.committed_slot = P4L_OFF_SLOT;
    for (uint32_t i = 0; i < P4L_SLOTS; i++) p6_settings_reset(&c->current.settings[i]);
    c->selected_index = 1u; /* first commit writes IDX0 */
    return P4L_OK;
}

static void remember_defaults(p4l_context *c, uint32_t record) {
    const uint8_t *p = c->compiled.envelope + A9CLUT_P3_PHOTO_OFF + A9CLUT_BR_DEFAULTS_OFF;
    for (unsigned i = 0; i < 8; ++i)
        c->record_defaults[record][i] = (int16_t)(p[2*i] | ((uint16_t)p[2*i+1] << 8));
}

static int32_t verify_snapshot_records(p4l_context *c, const p4l_snapshot *s) {
    for (uint32_t i = 0; i < P4L_SLOTS; i++) {
        if (s->mask & (1u << i)) {
            int32_t rc = lut_read_cached(c, &s->slot[i]);
            if (rc) return rc;
            remember_defaults(c, s->slot[i].record);
        }
        if (s->pending_mask & (1u << i)) {
            int32_t rc = lut_read_cached(c, &s->pending[i]);
            if (rc) return rc;
            remember_defaults(c, s->pending[i].record);
        }
    }
    for (uint32_t i = 0; i < P4L_PINS; i++) {
        if (s->pin_mask & (1u << i)) {
            int32_t rc = lut_read_cached(c, &s->pin[i]);
            if (rc) return rc;
        }
    }
    return P4L_OK;
}

/* With both indices missing on first open we have no record bitmap. Do not
 * grant a writer access to a supposedly empty library that contains JSON. */
static int32_t check_no_originals(p4l_context *c) {
    for (uint32_t i = 0; i < P4L_RECORDS; ++i) {
        if (is_canceled(c)) return P4L_CANCELED;
        char path[64];
        uint64_t fd;
        make_record_path(path, i);
        int32_t rc = c->io.open(c->io.opaque, path, P4L_READ, &fd);
        if (rc == P4L_NOTFOUND) continue;
        if (rc != P4L_OK || c->io.close(c->io.opaque, fd) != 0) return P4L_IO;
        return P4L_UNCERTAIN;
    }
    return P4L_OK;
}

static int32_t recover(p4l_context *c, int sweep_orphans) {
    int32_t rc = begin_op(c, P4L_RECOVER);
    if (rc) return rc;
    c->ready = 0u;
    if (c->io.prepare(c->io.opaque) != 0) return end_op(c, P4L_IO);
    int absent[2];
    for (unsigned i = 0; i < 2; ++i) {
        rc = read_index_copy(c, i, &c->index[i]);
        absent[i] = rc == P4L_NOTFOUND;
        if (rc == P4L_OK) rc = verify_snapshot_records(c, &c->index[i]);
        if (rc != P4L_OK && rc != P4L_FORMAT && rc != P4L_NOTFOUND && rc != P4L_LIMIT)
            return end_op(c, rc); /* cannot tell which generation is latest */
        c->index_valid[i] = rc == P4L_OK;
    }
    if (c->index_valid[0] && c->index_valid[1]) {
        /* Choose higher generation (with wrap-safe signed diff) */
        int32_t diff = (int32_t)(c->index[1].generation - c->index[0].generation);
        uint32_t win = (diff > 0) ? 1u : 0u;
        c->selected_index = win;
        c->current = c->index[win];
    } else if (c->index_valid[0]) {
        c->selected_index = 0u;
        c->current = c->index[0];
    } else if (c->index_valid[1]) {
        c->selected_index = 1u;
        c->current = c->index[1];
    } else {
        /* An unreadable library must not be converted into an empty one. */
        if (!absent[0] || !absent[1] || c->current.generation) return end_op(c, P4L_UNCERTAIN);
        rc = check_no_originals(c);
        if (rc != P4L_OK) return end_op(c, rc);
        l_zero(&c->current, sizeof(c->current));
        c->current.committed_slot = P4L_OFF_SLOT;
        for (uint32_t i = 0; i < P4L_SLOTS; i++) p6_settings_reset(&c->current.settings[i]);
        c->selected_index = 1u;
    }

    /* Clear ephemeral preview pin1 on boot recovery; keep durable committed pin0 */
    if (c->current.pin_mask & 2u) {
        c->current.pin_mask &= ~2u;
        l_zero(&c->current.pin[1], sizeof(c->current.pin[1]));
    }
    if (sweep_orphans && c->current.generation) gc_unreferenced_records(c);
    c->ready = 1u;
    return end_op(c, P4L_OK);
}

int32_t p4_library_recover(p4l_context *c) { return recover(c, 1); }
int32_t p4_library_recover_selection(p4l_context *c) { return recover(c, 0); }

int32_t p4_library_scan(p4l_context *c) {
    int32_t rc = begin_op(c, P4L_SCAN);
    if (rc) return rc;
    if (!c->ready) return end_op(c, P4L_IO);

    c->scan_valid = 0u;
    c->candidate_count = 0u;
    if (c->io.snapshot(c->io.opaque, c->card_row) != 0) return end_op(c, P4L_IO);

    char dir_path[128];
    if (!make_card_path(c->card_row, NULL, dir_path)) return end_op(c, P4L_NOTFOUND);

    for (uint32_t ord = 0; ; ord++) {
        if (is_canceled(c)) return end_op(c, P4L_CANCELED);
        char fname[64];
        uint32_t regular = 0;
        l_zero(fname, sizeof(fname));
        int32_t lr = c->io.list(c->io.opaque, dir_path, ord, fname, &regular);
        if (lr < 0) return end_op(c, P4L_IO);
        if (lr == 0) break;
        /* FORMAT.md: 256 directory entries total; 257th entry fails scan (not truncated) */
        if (ord >= P4L_CANDIDATES) return end_op(c, P4L_LIMIT);
        fname[63] = 0;
        if (!regular || !valid_json_filename(fname)) continue;

        char full[128];
        if (!make_card_path(c->card_row, fname, full)) continue;
        uint32_t fbytes = 0;
        int32_t rrc = read_entire_file(c, full, c->json, P4_JSON_MAX_BYTES, &fbytes);
        if (rrc == P4L_CANCELED) return end_op(c, P4L_CANCELED);
        if (rrc != P4L_OK) continue;

        if (p4_json_compile(c->json, fbytes, c->parser, sizeof(c->parser), &c->compiled) != P4J_OK)
            continue;

        p4l_candidate *cand = &c->candidates[c->candidate_count++];
        l_zero(cand, sizeof(*cand));
        cache_copy(cand->filename, fname, 64u);
        identity_from_result(&cand->id, &c->compiled);
        cand->bytes = fbytes;
    }

    c->scan_valid = 1u;
    return end_op(c, P4L_OK);
}

static int find_free_record(const p4l_snapshot *s) {
    uint64_t used = snapshot_record_bitmap(s);
    for (uint32_t r = 0; r < P4L_RECORDS; r++) {
        if (!(used & (1ULL << r))) return (int)r;
    }
    return -1;
}

int32_t p4_library_import(p4l_context *c, uint32_t candidate_idx, uint32_t target_slot) {
    int32_t rc = begin_op(c, P4L_REREAD);
    if (rc) return rc;
    if (!c->ready || !c->scan_valid || candidate_idx >= c->candidate_count)
        return end_op(c, P4L_ARGUMENT);

    const p4l_candidate *cand = &c->candidates[candidate_idx];

    /* 1. Re-read from SD and verify unchanged SHA-256 */
    char full[128];
    if (!make_card_path(c->card_row, cand->filename, full)) return end_op(c, P4L_IO);
    uint32_t fbytes = 0;
    rc = read_entire_file(c, full, c->json, P4_JSON_MAX_BYTES, &fbytes);
    if (rc != P4L_OK) return end_op(c, rc);
    if (fbytes != cand->bytes) return end_op(c, P4L_CHANGED);
    if (p4_json_compile(c->json, fbytes, c->parser, sizeof(c->parser), &c->compiled) != P4J_OK)
        return end_op(c, P4L_FORMAT);

    p4l_identity new_id;
    identity_from_result(&new_id, &c->compiled);
    if (!id_equal(&new_id, &cand->id)) return end_op(c, P4L_CHANGED);

    /* 2. Check existing slots for UUID match / conflict / downgrade / noop */
    uint32_t slot = target_slot;
    const p4l_identity *latest = NULL;
    for (uint32_t i = 0; i < P4L_SLOTS; i++) {
        const uint32_t bit = 1u << i;
        const p4l_identity *id = NULL;
        if ((c->current.mask & bit) && uuid_equal(c->current.slot[i].id.uuid, new_id.uuid))
            id = &c->current.slot[i].id;
        /* A protected slot can hold either a new revision or a different
         * UUID waiting to replace it. Both identities reserve this slot. */
        if ((c->current.pending_mask & bit) && uuid_equal(c->current.pending[i].id.uuid, new_id.uuid)
            && (!id || c->current.pending[i].id.revision >= id->revision))
            id = &c->current.pending[i].id;
        if (!id) continue;
        if (slot != P4L_AUTO_SLOT && slot != i) return end_op(c, P4L_CONFLICT);
        slot = i;
        latest = id;
    }

    if (latest) {
        if (new_id.revision < latest->revision) return end_op(c, P4L_DOWNGRADE);
        if (new_id.revision == latest->revision) {
            if (cache_equal(new_id.content_sha256, latest->content_sha256, 32u))
                return end_op(c, P4L_NOOP);
            return end_op(c, P4L_CONFLICT);
        }
    } else if (slot == P4L_AUTO_SLOT) {
        int free_s = -1;
        for (uint32_t i = 0; i < P4L_SLOTS; i++) {
            if (!(c->current.mask & (1u << i))) { free_s = (int)i; break; }
        }
        if (free_s < 0) return end_op(c, P4L_FULL);
        slot = (uint32_t)free_s;
    }
    if (slot >= P4L_SLOTS) return end_op(c, P4L_ARGUMENT);

    /* 3. Allocate free record 0..63, write Lxx.JSON exclusively, verify & populate Cxx.BIN */
    c->stage = P4L_RECORD;
    int rec = find_free_record(&c->current);
    if (rec < 0) return end_op(c, P4L_FULL);

    char rec_path[64];
    make_record_path(rec_path, (uint32_t)rec);
    (void)c->io.remove(c->io.opaque, rec_path);
    rc = write_and_sync_file(c, rec_path, P4L_EXCLUSIVE, c->json, fbytes);
    if (rc != P4L_OK) return end_op(c, rc);

    p4l_entry entry;
    entry.id = new_id;
    entry.record = (uint32_t)rec;
    entry.bytes = fbytes;

    c->stage = P4L_VERIFY;
    rc = lut_verify_cached(c, &entry);
    if (rc != P4L_OK) {
        (void)c->io.remove(c->io.opaque, rec_path);
        return end_op(c, rc);
    }

    remember_defaults(c, entry.record);

    /* 4. Prepare next dual-index snapshot off-stack (c->tx_next): if existing slot
     * identity is currently protected, stage into pending[slot]; else publish directly. */
    c->stage = P4L_INDEX;
    p4l_snapshot *next = &c->tx_next;
    *next = c->current;
    if ((next->mask & (1u << slot)) && id_is_protected(next, &next->slot[slot].id)) {
        next->pending[slot] = entry;
        next->pending_mask |= (1u << slot);
    } else {
        next->slot[slot] = entry;
        next->mask |= (1u << slot);
        next->pending_mask &= ~(1u << slot);
        l_zero(&next->pending[slot], sizeof(next->pending[slot]));
        p6_settings_reset(&next->settings[slot]);
    }

    rc = commit_index_tx(c, next);
    if (rc == P4L_OK) gc_unreferenced_records(c);
    return end_op(c, rc);
}

int32_t p4_library_publish_pending(p4l_context *c, uint32_t slot) {
    int32_t rc = begin_op(c, P4L_INDEX);
    if (rc) return rc;
    if (!c->ready || slot >= P4L_SLOTS) return end_op(c, P4L_ARGUMENT);
    if (!(c->current.pending_mask & (1u << slot))) return end_op(c, P4L_NOOP);
    if ((c->current.mask & (1u << slot)) && id_is_protected(&c->current, &c->current.slot[slot].id))
        return end_op(c, P4L_BUSY);

    p4l_snapshot *next = &c->tx_next;
    *next = c->current;
    next->slot[slot] = next->pending[slot];
    next->mask |= (1u << slot);
    next->pending_mask &= ~(1u << slot);
    l_zero(&next->pending[slot], sizeof(next->pending[slot]));
    p6_settings_reset(&next->settings[slot]);

    rc = commit_index_tx(c, next);
    if (rc == P4L_OK) gc_unreferenced_records(c);
    return end_op(c, rc);
}

int32_t p4_library_snapshot_defaults(p4l_context *c, p4l_snapshot *out, int16_t defaults[P4L_SLOTS][8]) {
    if (!c || !out) return P4L_ARGUMENT;
    int32_t rc = begin_op(c, P4L_IDLE);
    if (rc) return rc;
    *out = c->current;
    if (defaults) {
        for (uint32_t i = 0; i < P4L_SLOTS; ++i) {
            if (out->mask & (1u << i)) cache_copy(defaults[i], c->record_defaults[out->slot[i].record], sizeof(defaults[i]));
            else l_zero(defaults[i], sizeof(defaults[i]));
        }
    }
    return end_op(c, P4L_OK);
}

int32_t p4_library_snapshot(p4l_context *c, p4l_snapshot *out) {
    return p4_library_snapshot_defaults(c, out, NULL);
}

int32_t p4_library_candidates(p4l_context *c, uint32_t first, uint32_t count,
                              p4l_candidate *output, uint32_t *total) {
    if (!c || !total || (count > 0u && !output) || count > 16u) return P4L_ARGUMENT;
    int32_t rc = begin_op(c, P4L_IDLE);
    if (rc) return rc;
    *total = c->scan_valid ? c->candidate_count : 0u;
    if (c->scan_valid && first < c->candidate_count) {
        uint32_t avail = c->candidate_count - first;
        uint32_t n = (count < avail) ? count : avail;
        for (uint32_t i = 0; i < n; i++) output[i] = c->candidates[first + i];
    }
    return end_op(c, P4L_OK);
}

int32_t p6_library_commit(p4l_context *c, uint32_t slot,
                          const p4l_identity *identity, const p6_settings *settings) {
    int32_t rc = begin_op(c, P4L_INDEX);
    if (rc) return rc;
    if (!c->ready) return end_op(c, P4L_IO);

    p4l_snapshot *next = &c->tx_next;
    *next = c->current;
    if (slot == P4L_OFF_SLOT) {
        if (identity != NULL) return end_op(c, P4L_ARGUMENT);
        next->committed_slot = P4L_OFF_SLOT;
        l_zero(&next->committed, sizeof(next->committed));
        next->pin_mask = 0u;
        l_zero(next->pin, sizeof(next->pin));
    } else {
        if (slot >= P4L_SLOTS || !identity) return end_op(c, P4L_ARGUMENT);
        if (!(next->mask & (1u << slot)) || !id_equal(&next->slot[slot].id, identity))
            return end_op(c, P4L_NOTFOUND);
        if (settings) {
            if (!p6_settings_valid(settings)) return end_op(c, P4L_ARGUMENT);
            next->settings[slot] = *settings;
        }
        next->committed_slot = slot;
        next->committed = next->slot[slot].id;
        next->pin[0] = next->slot[slot];
        next->pin_mask = 1u; /* pin0 = committed; clears preview pin1 */
        l_zero(&next->pin[1], sizeof(next->pin[1]));
    }

    /* Only formerly referenced records can become garbage in this
     * selection transaction. Recovery still sweeps unexpected orphans. */
    uint64_t discarded = snapshot_record_bitmap(&c->current) & ~snapshot_record_bitmap(next);
    rc = commit_index_tx(c, next);
    if (rc == P4L_OK) gc_records(c, discarded);
    return end_op(c, rc);
}

int32_t p4_library_commit_selection(p4l_context *c, uint32_t slot, const p4l_identity *identity) {
    return p6_library_commit(c, slot, identity, NULL);
}

static int32_t delete_slots(p4l_context *c, uint32_t slot_mask, int release_selection) {
    int32_t rc = begin_op(c, P4L_INDEX);
    if (rc) return rc;
    if (!c->ready) return end_op(c, P4L_IO);
    if (slot_mask & ~((1u << P4L_SLOTS) - 1u)) return end_op(c, P4L_ARGUMENT);
    if (slot_mask == 0u) return end_op(c, P4L_NOOP);

    p4l_snapshot *next = &c->tx_next;
    *next = c->current;
    for (uint32_t i = 0; i < P4L_SLOTS; i++) {
        if (!(slot_mask & (1u << i))) continue;
        if (next->committed_slot == i) {
            if (!release_selection) return end_op(c, P4L_BUSY);
            next->committed_slot = P4L_OFF_SLOT;
            l_zero(&next->committed, sizeof(next->committed));
        }
        for (uint32_t p = 0; p < P4L_PINS; p++) {
            if (!(next->mask & (1u << i)) || !(next->pin_mask & (1u << p)) ||
                !id_equal(&next->pin[p].id, &next->slot[i].id)) continue;
            if (!release_selection) return end_op(c, P4L_BUSY);
            next->pin_mask &= ~(1u << p);
            l_zero(&next->pin[p], sizeof(next->pin[p]));
        }
        next->mask &= ~(1u << i);
        next->pending_mask &= ~(1u << i);
        l_zero(&next->slot[i], sizeof(next->slot[i]));
        l_zero(&next->pending[i], sizeof(next->pending[i]));
        p6_settings_reset(&next->settings[i]);
    }
    rc = commit_index_tx(c, next);
    if (rc == P4L_OK) gc_unreferenced_records(c);
    return end_op(c, rc);
}

int32_t p6_library_delete(p4l_context *c, uint32_t slot_mask) {
    return delete_slots(c, slot_mask, 0);
}

int32_t p6_library_delete_inactive(p4l_context *c, uint32_t slot_mask) {
    return delete_slots(c, slot_mask, 1);
}

int32_t p4_library_set_preview(p4l_context *c, const p4l_identity *identity) {
    int32_t rc = begin_op(c, P4L_IDLE);
    if (rc) return rc;
    if (!c->ready) return end_op(c, P4L_IO);
    if (!identity) {
        c->current.pin_mask &= ~2u;
        l_zero(&c->current.pin[1], sizeof(c->current.pin[1]));
        return end_op(c, P4L_OK);
    }
    const p4l_entry *e = find_entry_by_id(&c->current, identity);
    if (!e) return end_op(c, P4L_NOTFOUND);
    c->current.pin[1] = *e;
    c->current.pin_mask |= 2u;
    return end_op(c, P4L_OK);
}

int32_t p4_library_protect(p4l_context *c, const p4l_identity *ids, uint32_t count) {
    if (!c || count > P4L_PINS || (count > 0u && !ids)) return P4L_ARGUMENT;
    if (count == 0u) return p4_library_set_preview(c, NULL);
    if (c->current.committed_slot < P4L_SLOTS) {
        if (!id_equal(&ids[0], &c->current.committed)) return P4L_ARGUMENT;
        return p4_library_set_preview(c, (count == 2u) ? &ids[1] : NULL);
    }
    if (count == 1u) return p4_library_set_preview(c, &ids[0]);
    return P4L_ARGUMENT;
}

int32_t p4_library_load(p4l_context *c, const p4l_identity *id, p4_json_result *out) {
    int32_t rc = begin_op(c, P4L_VERIFY);
    if (rc) return rc;
    if (!c->ready || !id || !out) return end_op(c, P4L_ARGUMENT);
    const p4l_entry *e = find_entry_by_id(&c->current, id);
    if (!e) return end_op(c, P4L_NOTFOUND);
    /* A confirmed selection must survive restart. RAM alone is not a backing record. */
    rc = lut_read_stored(c, e);
    if (rc == P4L_OK) cache_copy(out, &c->compiled, (uint32_t)sizeof(*out));
    return end_op(c, rc);
}

void p4_library_cancel(p4l_context *c) {
    if (c) __atomic_store_n(&c->cancel, 1u, __ATOMIC_RELEASE);
}

int32_t p4_library_resume(p4l_context *c) {
    if (!c) return P4L_ARGUMENT;
    if (__atomic_load_n(&c->busy, __ATOMIC_ACQUIRE)) return P4L_BUSY;
    __atomic_store_n(&c->cancel, 0u, __ATOMIC_RELEASE);
    return P4L_OK;
}
