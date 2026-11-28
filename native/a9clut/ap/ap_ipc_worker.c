#include "ap_clut.h"
#include "p6_blend.h"
#include "cache_common.h"

/* ============================================================================
 * Sony A9M3 (4.00) AP <-> CP RPC Transport & Generation-Coalesced Owner Worker
 * Transport: sub_33258D0 (0x90030001, api_id = 0x41F0, synchronous 32 B ACK).
 * ============================================================================ */

static a9clut_ap_state g_a9clut_ap;
static p4l_snapshot    g_ap_snap_buf; /* off-stack (5.7 KiB) to protect small UI thread stacks */

a9clut_ap_state *a9clut_ap_get_state(void) {
    return &g_a9clut_ap;
}

static void ap_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = 0;
}

static inline void ap_lock(void) {
    uint32_t exp;
    do {
        exp = 0u;
    } while (!__atomic_compare_exchange_n(&g_a9clut_ap.lock, &exp, 1u, 0,
                                          __ATOMIC_ACQUIRE, __ATOMIC_RELAXED));
}
static inline void ap_unlock(void) {
    __atomic_store_n(&g_a9clut_ap.lock, 0u, __ATOMIC_RELEASE);
}

static uint32_t next_seq(void) {
    uint32_t s = __atomic_add_fetch(&g_a9clut_ap.rpc_seq, 1u, __ATOMIC_ACQ_REL);
    return s ? s : __atomic_add_fetch(&g_a9clut_ap.rpc_seq, 1u, __ATOMIC_ACQ_REL);
}

static int32_t rpc_call(const void *req, size_t req_len, a9clut_rpc_reply *rep) {
    const a9clut_rpc_req_hdr *hdr = (const a9clut_rpc_req_hdr *)req;
    ap_zero(rep, sizeof(*rep));
    clut_exec_infra_cmd(A9CLUT_IPC_MQ_ID, req, req_len, A9CLUT_IPC_API_ID, rep, sizeof(*rep));
    if (rep->msg_type != 1u || rep->api_id != A9CLUT_IPC_API_ID ||
        rep->magic != A9CLUT_RPC_MAGIC || rep->seq != hdr->seq || rep->op != hdr->op) {
        return A9CLUT_ST_NOT_READY;
    }
    return rep->status;
}

/* ---------- Synchronous RPC Primitives ---------- */

int32_t a9clut_ap_ipc_ping(uint32_t *out_active_marker) {
    a9clut_rpc_req_hdr req;
    a9clut_rpc_reply rep;
    ap_zero(&req, sizeof(req));
    req.msg_type = 5u;
    req.op       = A9CLUT_OP_PING;
    req.api_id   = A9CLUT_IPC_API_ID;
    req.magic    = A9CLUT_RPC_MAGIC;
    req.seq      = next_seq();

    int32_t rc = rpc_call(&req, sizeof(req), &rep);
    if (rc == A9CLUT_ST_OK && out_active_marker) {
        *out_active_marker = rep.style_marker;
    }
    return rc;
}

int32_t a9clut_ap_ipc_select(uint32_t bank, uint64_t gen, uint32_t *out_marker) {
    a9clut_rpc_req_hdr req;
    a9clut_rpc_reply rep;
    ap_zero(&req, sizeof(req));
    req.msg_type = 5u;
    req.op       = A9CLUT_OP_SELECT;
    req.api_id   = A9CLUT_IPC_API_ID;
    req.magic    = A9CLUT_RPC_MAGIC;
    req.seq      = next_seq();
    req.arg0     = bank;
    req.arg2     = (uint32_t)gen;
    req.arg3     = (uint32_t)(gen >> 32);

    int32_t rc = rpc_call(&req, sizeof(req), &rep);
    if (rc == A9CLUT_ST_OK && out_marker) {
        *out_marker = rep.style_marker;
    }
    return rc;
}

int32_t a9clut_ap_ipc_off(void) {
    a9clut_rpc_req_hdr req;
    a9clut_rpc_reply rep;
    ap_zero(&req, sizeof(req));
    req.msg_type = 5u;
    req.op       = A9CLUT_OP_OFF;
    req.api_id   = A9CLUT_IPC_API_ID;
    req.magic    = A9CLUT_RPC_MAGIC;
    req.seq      = next_seq();
    return rpc_call(&req, sizeof(req), &rep);
}

static void invalidate_cp_cache(void) {
    ap_zero(g_a9clut_ap.bank_cache, sizeof(g_a9clut_ap.bank_cache));
    g_a9clut_ap.bank_cache_cursor = 0u;
}

static a9clut_cp_bank_cache *find_cp_cache(const uint8_t sha[32], const p6_settings *st) {
    for (uint32_t i = 0; i < A9CLUT_AP_BANK_CACHE_LEN; i++) {
        a9clut_cp_bank_cache *e = &g_a9clut_ap.bank_cache[i];
        if (e->valid &&
            cache_equal(e->content_sha256, sha, 32u) &&
            cache_equal(&e->settings, st, (uint32_t)sizeof(*st))) {
            return e;
        }
    }
    return NULL;
}

static void record_cp_cache(const uint8_t sha[32], const p6_settings *st,
                            uint32_t bank, uint64_t gen) {
    uint32_t idx = g_a9clut_ap.bank_cache_cursor++ % A9CLUT_AP_BANK_CACHE_LEN;
    a9clut_cp_bank_cache *e = &g_a9clut_ap.bank_cache[idx];
    e->valid = 1u;
    e->bank = bank;
    e->generation = gen;
    cache_copy(e->content_sha256, sha, 32u);
    e->settings = *st;
}

int32_t a9clut_ap_ipc_upload(const p4_json_result *res, const p6_settings *st,
                             uint32_t activate, uint32_t *out_bank,
                             uint32_t *out_marker, uint64_t *out_gen) {
    if (!res || !st || res->envelope_bytes < A9CLUT_P3_BASE_BYTES ||
        res->envelope_bytes > A9CLUT_P3_FULL_BYTES) {
        return A9CLUT_ST_BAD_ARG;
    }

    /* Fast path: if identical (content_sha256, settings) already resides on CP, try SELECT first */
    if (activate && g_a9clut_ap.cp_synced) {
        a9clut_cp_bank_cache *hit = find_cp_cache(res->content_sha256, st);
        if (hit) {
            uint32_t mk = 0;
            int32_t src = a9clut_ap_ipc_select(hit->bank, hit->generation, &mk);
            if (src == A9CLUT_ST_OK) {
                if (out_bank)   *out_bank   = hit->bank;
                if (out_marker) *out_marker = mk;
                if (out_gen)    *out_gen    = hit->generation;
                return A9CLUT_ST_OK;
            }
            /* Stale / reclaimed on CP: invalidate entry and fall through to full upload */
            hit->valid = 0u;
        }
    }

    /* 1. BEGIN (retry briefly if CP returns BUSY while a burst capture drains) */
    a9clut_rpc_req_hdr breq;
    a9clut_rpc_reply rep;
    int32_t rc = A9CLUT_ST_BUSY;
    for (uint32_t attempt = 0; attempt < 4u; attempt++) {
        ap_zero(&breq, sizeof(breq));
        breq.msg_type = 5u;
        breq.op       = A9CLUT_OP_BEGIN;
        breq.api_id   = A9CLUT_IPC_API_ID;
        breq.magic    = A9CLUT_RPC_MAGIC;
        breq.seq      = next_seq();
        breq.arg0     = res->envelope_bytes;
        rc = rpc_call(&breq, sizeof(breq), &rep);
        if (rc != A9CLUT_ST_BUSY) break;
        (void)clut_usleep(5000u);
    }
    if (rc != A9CLUT_ST_OK) return rc;

    /* 2. WRITE chunks (up to 1024 B each) */
    a9clut_rpc_write_req wreq;
    for (uint32_t off = 0; off < res->envelope_bytes; off += A9CLUT_RPC_CHUNK_MAX) {
        uint32_t chunk = res->envelope_bytes - off;
        if (chunk > A9CLUT_RPC_CHUNK_MAX) chunk = A9CLUT_RPC_CHUNK_MAX;
        ap_zero(&wreq.hdr, sizeof(wreq.hdr));
        wreq.hdr.msg_type = 5u;
        wreq.hdr.op       = A9CLUT_OP_WRITE;
        wreq.hdr.api_id   = A9CLUT_IPC_API_ID;
        wreq.hdr.magic    = A9CLUT_RPC_MAGIC;
        wreq.hdr.seq      = next_seq();
        wreq.hdr.arg0     = off;
        wreq.hdr.arg1     = chunk;
        cache_copy(wreq.data, res->envelope + off, chunk);
        rc = rpc_call(&wreq, sizeof(wreq.hdr) + chunk, &rep);
        if (rc != A9CLUT_ST_OK) return rc;
    }

    /* 3. COMMIT (CRC + strength + delta[8] + optional immediate activation) */
    a9clut_rpc_commit_req creq;
    ap_zero(&creq, sizeof(creq));
    creq.hdr.msg_type = 5u;
    creq.hdr.op       = A9CLUT_OP_COMMIT;
    creq.hdr.api_id   = A9CLUT_IPC_API_ID;
    creq.hdr.magic    = A9CLUT_RPC_MAGIC;
    creq.hdr.seq      = next_seq();
    for (uint32_t i = 0; i < 8u; i++) creq.delta[i] = st->delta[i];
    creq.strength     = st->strength;
    creq.flags        = activate ? 1u : 0u;
    creq.expected_crc = ~cache_crc_update(~0u, res->envelope, res->envelope_bytes);

    rc = rpc_call(&creq, sizeof(creq), &rep);
    if (rc != A9CLUT_ST_OK) return rc;

    uint64_t gen = (uint64_t)rep.gen_lo | ((uint64_t)rep.gen_hi << 32);
    g_a9clut_ap.cp_synced = 1u;
    record_cp_cache(res->content_sha256, st, rep.bank, gen);

    if (out_bank)   *out_bank   = rep.bank;
    if (out_marker) *out_marker = rep.style_marker;
    if (out_gen)    *out_gen    = gen;
    return A9CLUT_ST_OK;
}

/* ---------- Backend Initialization & Worker State Machine ---------- */

static void sync_cached_meta(void) {
    if (!g_a9clut_ap.lib_ctx) return;
    if (p4_library_snapshot(g_a9clut_ap.lib_ctx, &g_ap_snap_buf) == P4L_OK) {
        for (uint32_t i = 0u; i < P4L_SLOTS; i++) {
            g_a9clut_ap.cached_settings[i] = g_ap_snap_buf.settings[i];
        }
        __atomic_store_n(&g_a9clut_ap.cached_committed_slot,
                         g_ap_snap_buf.committed_slot, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9clut_ap.cached_mask,
                         g_ap_snap_buf.mask, __ATOMIC_RELEASE);
    }
}

/* Native Sony sequence manager async job (exact layout verified in a9csnd) */
#define A9CLUT_JOB_MAGIC 0x434C5554u

typedef struct {
    uintptr_t *vtable;
    uint32_t   base_pad[4];
    uintptr_t  private_vtable[7];
    uint32_t   magic;
} a9clut_seq_job;

static void clut_job_destroy(a9clut_seq_job *j) {
    if (j && j->magic == A9CLUT_JOB_MAGIC) {
        j->magic = 0u;
        clut_native_base_destroy(j);
    }
}

static void clut_job_delete(a9clut_seq_job *j) {
    if (!j) return;
    clut_job_destroy(j);
    clut_native_sized_delete(j, sizeof(*j));
}

static void clut_job_execute(a9clut_seq_job *j) {
    if (!j || j->magic != A9CLUT_JOB_MAGIC) return;
    for (;;) {
        while (__atomic_load_n(&g_a9clut_ap.req_pending, __ATOMIC_ACQUIRE)) {
            (void)a9clut_worker_step_once();
        }
        __atomic_store_n(&g_a9clut_ap.worker_queued, 0u, __ATOMIC_RELEASE);
        /* Double-check to eliminate lost-wakeup window */
        if (!__atomic_load_n(&g_a9clut_ap.req_pending, __ATOMIC_ACQUIRE)) {
            break;
        }
        uint32_t exp = 0u;
        if (!__atomic_compare_exchange_n(&g_a9clut_ap.worker_queued, &exp, 1u, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            break;
        }
    }
}

static void clut_job_cancel(a9clut_seq_job *j) {
    (void)j;
    clut_native_empty_cancel();
}

static void clut_job_abandon(a9clut_seq_job *j) {
    (void)j;
    clut_native_empty_finish();
}

void a9clut_worker_kick_async(void) {
    void *mgr = clut_native_manager_get();
    if (!mgr) return; /* Offline Unicorn harness steps manually */

    uint32_t exp = 0u;
    if (!__atomic_compare_exchange_n(&g_a9clut_ap.worker_queued, &exp, 1u, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        return; /* Single-flight worker job already queued/running */
    }

    a9clut_seq_job *j = (a9clut_seq_job *)clut_malloc(sizeof(*j));
    if (!j) {
        __atomic_store_n(&g_a9clut_ap.worker_queued, 0u, __ATOMIC_RELEASE);
        return;
    }
    ap_zero(j, sizeof(*j));
    clut_native_base_construct(j);
    j->private_vtable[0] = 0u;
    j->private_vtable[1] = a9clut_get_aslr_base() + 0x0544fbb8u;
    j->private_vtable[2] = (uintptr_t)clut_job_destroy;
    j->private_vtable[3] = (uintptr_t)clut_job_delete;
    j->private_vtable[4] = (uintptr_t)clut_job_execute;
    j->private_vtable[5] = (uintptr_t)clut_job_cancel;
    j->private_vtable[6] = (uintptr_t)clut_job_abandon;
    j->vtable = &j->private_vtable[2];
    j->magic = A9CLUT_JOB_MAGIC;
    clut_native_register(mgr, j, 0x1a6u, 0, 1);
}

int32_t a9clut_ap_backend_init(void) {
    ap_lock();
    if (g_a9clut_ap.initialized) {
        ap_unlock();
        return P4L_OK;
    }
    /* Clear all fields EXCEPT lock (keep spinlock held!) */
    g_a9clut_ap.rpc_seq = 0u;
    g_a9clut_ap.active_marker = 0u;
    g_a9clut_ap.active_slot = P4L_OFF_SLOT;
    g_a9clut_ap.cp_synced = 0u;
    ap_zero(g_a9clut_ap.active_adj, sizeof(g_a9clut_ap.active_adj));
    p6_settings_reset(&g_a9clut_ap.active_settings);
    g_a9clut_ap.req_pending = 0u;
    g_a9clut_ap.req_gen_counter = 0u;
    g_a9clut_ap.worker_state = A9CLUT_WST_IDLE;
    g_a9clut_ap.last_error = 0;
    ap_zero(&g_a9clut_ap.pending_req, sizeof(g_a9clut_ap.pending_req));
    g_a9clut_ap.lib_ctx = NULL;
    g_a9clut_ap.selected_card = 0u;
    g_a9clut_ap.worker_queued = 0u;
    g_a9clut_ap.cached_mask = 0u;
    g_a9clut_ap.cached_committed_slot = P4L_OFF_SLOT;
    for (uint32_t i = 0u; i < P4L_SLOTS; i++) {
        p6_settings_reset(&g_a9clut_ap.cached_settings[i]);
    }
    invalidate_cp_cache();

    p4l_context *ctx = (p4l_context *)clut_malloc(p4_library_context_bytes());
    if (!ctx) {
        ap_unlock();
        return P4L_IO;
    }
    p4l_ports ports;
    a9clut_ap_fill_ports(&ports, &g_a9clut_ap.selected_card);
    if (p4_library_init(ctx, &ports) != P4L_OK) {
        clut_free(ctx);
        ap_unlock();
        return P4L_IO;
    }
    g_a9clut_ap.lib_ctx = ctx;
    g_a9clut_ap.initialized = 1u;
    ap_unlock();

    int32_t rc = p4_library_recover(ctx);
    sync_cached_meta();
    return rc;
}

static int32_t apply_slot_to_cp(uint32_t slot, const p6_settings *st, int is_commit) {
    p4l_snapshot *snap = &g_ap_snap_buf;
    if (p4_library_snapshot(g_a9clut_ap.lib_ctx, snap) != P4L_OK) return P4L_IO;
    if (slot >= P4L_SLOTS || !(snap->mask & (1u << slot))) return P4L_NOTFOUND;

    p6_settings eff_st = st ? *st : snap->settings[slot];
    if (!p6_settings_valid(&eff_st)) p6_settings_reset(&eff_st);

    p4_json_result *compiled = (p4_json_result *)clut_malloc(sizeof(p4_json_result));
    if (!compiled) return P4L_IO;

    int32_t rc = p4_library_load(g_a9clut_ap.lib_ctx, &snap->slot[slot].id, compiled);
    if (rc != P4L_OK) {
        clut_free(compiled);
        return rc;
    }

    uint32_t bank = 0, marker = 0;
    uint64_t gen = 0;
    int32_t irc = a9clut_ap_ipc_upload(compiled, &eff_st, 1u, &bank, &marker, &gen);
    if (irc != A9CLUT_ST_OK) {
        clut_free(compiled);
        return (irc == A9CLUT_ST_BUSY) ? P4L_BUSY : P4L_IO;
    }

    /* Extract effective 8 native adjustments */
    int16_t defs[8];
    for (uint32_t i = 0; i < 8u; i++) {
        uint32_t off = A9CLUT_P3_PHOTO_OFF + A9CLUT_BR_DEFAULTS_OFF + i * 2u;
        defs[i] = (int16_t)((uint16_t)compiled->envelope[off] | ((uint16_t)compiled->envelope[off + 1u] << 8));
    }
    int16_t eff_adj[8];
    a9clut_compute_effective_adj(defs, eff_st.delta, eff_adj);
    clut_free(compiled);

    if (is_commit) {
        rc = p6_library_commit(g_a9clut_ap.lib_ctx, slot, &snap->slot[slot].id, &eff_st);
        if (rc != P4L_OK) return rc;
    } else {
        (void)p4_library_set_preview(g_a9clut_ap.lib_ctx, &snap->slot[slot].id);
    }

    ap_lock();
    g_a9clut_ap.active_marker   = marker;
    g_a9clut_ap.active_slot     = slot;
    g_a9clut_ap.active_settings = eff_st;
    cache_copy(g_a9clut_ap.active_adj, eff_adj, (uint32_t)sizeof(eff_adj));
    ap_unlock();
    return P4L_OK;
}

uint32_t a9clut_worker_submit(uint32_t kind, uint32_t slot, uint32_t cand_or_mask,
                              uint32_t card_idx, const p6_settings *st) {
    ap_lock();
    uint32_t gen = ++g_a9clut_ap.req_gen_counter;
    if (!gen) gen = ++g_a9clut_ap.req_gen_counter;
    g_a9clut_ap.pending_req.kind          = kind;
    g_a9clut_ap.pending_req.gen           = gen;
    g_a9clut_ap.pending_req.slot          = slot;
    g_a9clut_ap.pending_req.candidate_idx = cand_or_mask;
    g_a9clut_ap.pending_req.delete_mask   = cand_or_mask;
    g_a9clut_ap.pending_req.card_index    = card_idx;
    if (st) g_a9clut_ap.pending_req.settings = *st;
    else    p6_settings_reset(&g_a9clut_ap.pending_req.settings);
    g_a9clut_ap.req_pending = 1u;
    g_a9clut_ap.worker_state = A9CLUT_WST_RUNNING;
    ap_unlock();
    a9clut_worker_kick_async();
    return gen;
}

int32_t a9clut_worker_step_once(void) {
    a9clut_worker_req req;
    ap_lock();
    if (!g_a9clut_ap.req_pending) {
        ap_unlock();
        return P4L_NOOP;
    }
    req = g_a9clut_ap.pending_req;
    g_a9clut_ap.req_pending = 0u;
    g_a9clut_ap.selected_card = req.card_index;
    ap_unlock();

    if (!g_a9clut_ap.initialized) {
        int32_t irc = a9clut_ap_backend_init();
        if (irc != P4L_OK) {
            g_a9clut_ap.last_error = irc;
            g_a9clut_ap.worker_state = A9CLUT_WST_ERROR;
            return irc;
        }
    }

    if (req.kind != A9CLUT_REQ_QUIESCE && g_a9clut_ap.lib_ctx && g_a9clut_ap.lib_ctx->cancel) {
        (void)p4_library_resume(g_a9clut_ap.lib_ctx);
    }

    int32_t rc = P4L_OK;
    switch (req.kind) {
    case A9CLUT_REQ_BOOT_RESTORE: {
        invalidate_cp_cache();
        g_a9clut_ap.cp_synced = 0u;
        uint32_t cp_mk = 0;
        if (a9clut_ap_ipc_ping(&cp_mk) == A9CLUT_ST_OK) {
            g_a9clut_ap.cp_synced = 1u;
        }
        p4l_snapshot *snap = &g_ap_snap_buf;
        if (p4_library_snapshot(g_a9clut_ap.lib_ctx, snap) == P4L_OK &&
            snap->committed_slot < P4L_SLOTS) {
            rc = apply_slot_to_cp(snap->committed_slot, &snap->settings[snap->committed_slot], 0);
        } else {
            if (g_a9clut_ap.cp_synced && cp_mk != 0u) {
                (void)a9clut_ap_ipc_off();
            }
            g_a9clut_ap.active_marker = 0u;
            g_a9clut_ap.active_slot = P4L_OFF_SLOT;
        }
        sync_cached_meta();
        break;
    }

    case A9CLUT_REQ_PREVIEW: {
        /* Coalesce: if a newer request already arrived, skip obsolete preview */
        if (req.gen != __atomic_load_n(&g_a9clut_ap.req_gen_counter, __ATOMIC_ACQUIRE)) {
            rc = P4L_NOOP;
            break;
        }
        if (req.slot == P4L_OFF_SLOT) {
            (void)a9clut_ap_ipc_off();
            (void)p4_library_set_preview(g_a9clut_ap.lib_ctx, NULL);
            ap_lock();
            g_a9clut_ap.active_marker = 0u;
            g_a9clut_ap.active_slot = P4L_OFF_SLOT;
            ap_unlock();
            rc = P4L_OK;
        } else {
            rc = apply_slot_to_cp(req.slot, &req.settings, 0);
        }
        break;
    }

    case A9CLUT_REQ_COMMIT: {
        if (req.slot == P4L_OFF_SLOT) {
            int32_t orc = a9clut_ap_ipc_off();
            if (orc != A9CLUT_ST_OK) {
                rc = P4L_IO;
            } else {
                rc = p6_library_commit(g_a9clut_ap.lib_ctx, P4L_OFF_SLOT, NULL, NULL);
                if (rc == P4L_OK) {
                    ap_lock();
                    g_a9clut_ap.active_marker = 0u;
                    g_a9clut_ap.active_slot = P4L_OFF_SLOT;
                    ap_unlock();
                }
            }
        } else {
            rc = apply_slot_to_cp(req.slot, &req.settings, 1);
        }
        sync_cached_meta();
        break;
    }

    case A9CLUT_REQ_OFF: {
        (void)a9clut_ap_ipc_off();
        rc = p6_library_commit(g_a9clut_ap.lib_ctx, P4L_OFF_SLOT, NULL, NULL);
        ap_lock();
        g_a9clut_ap.active_marker = 0u;
        g_a9clut_ap.active_slot = P4L_OFF_SLOT;
        ap_unlock();
        sync_cached_meta();
        break;
    }

    case A9CLUT_REQ_SCAN:
        rc = p4_library_scan(g_a9clut_ap.lib_ctx);
        break;

    case A9CLUT_REQ_IMPORT:
        rc = p4_library_import(g_a9clut_ap.lib_ctx, req.candidate_idx, req.slot);
        sync_cached_meta();
        break;

    case A9CLUT_REQ_DELETE: {
        /* If deleting active/committed slot, transition cleanly to OFF first */
        p4l_snapshot *snap = &g_ap_snap_buf;
        if (p4_library_snapshot(g_a9clut_ap.lib_ctx, snap) == P4L_OK) {
            if (snap->committed_slot < P4L_SLOTS && (req.delete_mask & (1u << snap->committed_slot))) {
                (void)a9clut_ap_ipc_off();
                (void)p6_library_commit(g_a9clut_ap.lib_ctx, P4L_OFF_SLOT, NULL, NULL);
                g_a9clut_ap.active_marker = 0u;
                g_a9clut_ap.active_slot = P4L_OFF_SLOT;
            }
            (void)p4_library_set_preview(g_a9clut_ap.lib_ctx, NULL);
        }
        rc = p6_library_delete(g_a9clut_ap.lib_ctx, req.delete_mask);
        sync_cached_meta();
        break;
    }

    case A9CLUT_REQ_QUIESCE:
        if (g_a9clut_ap.lib_ctx) p4_library_cancel(g_a9clut_ap.lib_ctx);
        invalidate_cp_cache();
        g_a9clut_ap.cp_synced = 0u;
        rc = P4L_OK;
        break;

    default:
        rc = P4L_ARGUMENT;
        break;
    }

    ap_lock();
    g_a9clut_ap.last_error = rc;
    g_a9clut_ap.worker_state = (rc == P4L_OK || rc == P4L_NOOP) ? A9CLUT_WST_DONE : A9CLUT_WST_ERROR;
    ap_unlock();
    return rc;
}

int32_t a9clut_ap_get_snapshot(p4l_snapshot *out) {
    if (!g_a9clut_ap.initialized || !g_a9clut_ap.lib_ctx) return P4L_IO;
    return p4_library_snapshot(g_a9clut_ap.lib_ctx, out);
}

int32_t a9clut_ap_get_candidates(uint32_t first, uint32_t count,
                                 p4l_candidate *out, uint32_t *total) {
    if (!g_a9clut_ap.initialized || !g_a9clut_ap.lib_ctx) return P4L_IO;
    return p4_library_candidates(g_a9clut_ap.lib_ctx, first, count, out, total);
}
