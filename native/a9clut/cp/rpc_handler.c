#include "cp_engine.h"
#include "cache_common.h"
#include "live_origin.h"
#include "live_style_tag.h"
#include <stddef.h>

/* Written by the host packager in our linked read-only section. Source-only
 * links deliberately have no ID; do not report them as packaged builds. */
__attribute__((section(".rodata.cp_build_id"), aligned(4)))
const volatile uint8_t a9clut_cp_build_id[16] = {0};

/* ============================================================================
 * Sony A9M3 (4.00) CP Custom-LUT RPC Handler (MQ 0x90030001, api_id = 0x41F0)
 * Handles serialized chunked upload -> P3 validation -> strength
 * materialization -> atomic 63-bank publication -> safe live activation / OFF.
 * ============================================================================ */

static void rpc_zero(void *dst, uint32_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = 0;
}

static void init_reply(a9clut_rpc_reply *rep, const a9clut_rpc_req_hdr *req, int32_t status) {
    rpc_zero(rep, (uint32_t)sizeof(*rep));
    rep->msg_type = 1u; /* standard CP reply message class */
    rep->op       = req->op;
    rep->api_id   = A9CLUT_IPC_API_ID;
    rep->magic    = A9CLUT_RPC_MAGIC;
    rep->seq      = req->seq;
    rep->status   = status;
    rep->bank     = 0xFFFFFFFFu;
    rep->style_marker = __atomic_load_n(&g_a9clut_cp.active_marker, __ATOMIC_ACQUIRE);
    if (g_a9clut_cp.active_lease.held) {
        rep->bank   = g_a9clut_cp.active_lease.slot;
        rep->gen_lo = (uint32_t)g_a9clut_cp.active_lease.generation;
        rep->gen_hi = (uint32_t)(g_a9clut_cp.active_lease.generation >> 32);
    }
}

/* This dispatcher also services native camera commands. If no reply buffer
 * is free, let AP's existing deadline expire and return the input message
 * to its native owner. Do not retry or undo an already applied selection. */
static void try_reply(const a9clut_rpc_reply *rep, uint32_t dst) {
    void *payload=NULL;
    if (a9clut_cp_msg_alloc(dst,&payload,sizeof(*rep),0u)!=0) return;
    a9clut_cp_msg_set_source(payload,A9CLUT_IPC_MQ_ID);
    cache_copy(payload,rep,sizeof(*rep));
    if (a9clut_cp_msg_send(dst,payload)!=0)
        a9clut_cp_msg_release(dst,payload);
}

/* Activate a published (bank, gen) as the live active marker, holding a lease
 * throughout and releasing the prior active lease only AFTER the switch. */
static int32_t activate_bank_locked(uint32_t bank, uint64_t gen, const a9clut_rpc_select_req *want,
                                    const a9clut_library_source *source, uint32_t seq) {
    if (bank >= P6C_BANKS || !gen) return A9CLUT_ST_BAD_ARG;
    uint32_t serial=0;
    if (source) {
        serial=g_a9clut_cp.last_serial+1u;
        if (seq>serial) serial=seq;
        if (serial>LIVE_SERIAL_MAX) return A9CLUT_ST_STATE;
    }
    p6c_lease new_lease = { 0, 0, 0 };
    int rc = p6c_acquire(&g_a9clut_cp.cache, bank, gen, &new_lease);
    if (rc == P6C_STALE || (want && rc == P6C_BUSY && !p6c_refs(&g_a9clut_cp.cache, bank)))
        return A9CLUT_ST_STALE;
    if (rc != P6C_OK)    return A9CLUT_ST_BUSY;

    if (want) {
        const a9clut_bank_payload *bp = a9clut_cp_bank_endpoint(bank);
        if (!bp || (bp->deferred_strength && !source) || bp->strength != want->hdr.arg1 ||
            (source && (source->revision != g_a9clut_cp.recipe[bank].revision ||
                !cache_equal(source->uuid, g_a9clut_cp.recipe[bank].uuid, 16u))) ||
            !cache_equal(g_a9clut_cp.published_sha[bank], want->content_sha256, 32u)) {
            (void)p6c_release(&g_a9clut_cp.cache, &new_lease);
            return A9CLUT_ST_STALE;
        }
    }

    p6c_lease old_lease = g_a9clut_cp.active_lease;
    __atomic_store_n(&g_a9clut_cp.active_serial, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9clut_cp.active_library, 0u, __ATOMIC_RELEASE);
    a9clut_cp_live_invalidate();
    g_a9clut_cp.active_lease  = new_lease;
    __atomic_store_n(&g_a9clut_cp.active_marker, a9clut_bank_to_marker(bank), __ATOMIC_RELEASE);
    if (source) __atomic_store_n(&g_a9clut_cp.active_library,
                                 ((source->slot + 1u) << 8) | bank, __ATOMIC_RELEASE);
    if (serial) {
        g_a9clut_cp.last_serial=serial;
        __atomic_store_n(&g_a9clut_cp.active_serial,serial,__ATOMIC_RELEASE);
    }
    __asm__ volatile("dmb sy" ::: "memory");

    if (old_lease.held) {
        (void)p6c_release(&g_a9clut_cp.cache, &old_lease);
    }
#ifdef A9PHOTO_INLINE_RESEARCH
    /* Serialized commit/select succeeded. Record the publication before the
     * optional reply; a missing reply is not a second activation. */
    extern void a9photo_dir_activation(void);
    if (source) a9photo_dir_activation();
#endif
    return A9CLUT_ST_OK;
}

static void deactivate_active_locked(void) {
    __atomic_store_n(&g_a9clut_cp.active_serial,0u,__ATOMIC_RELEASE);
    a9clut_cp_live_invalidate();
    p6c_lease old_lease = g_a9clut_cp.active_lease;
    __atomic_store_n(&g_a9clut_cp.active_library, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_a9clut_cp.active_marker, 0u, __ATOMIC_RELEASE);
    rpc_zero(&g_a9clut_cp.active_lease, (uint32_t)sizeof(g_a9clut_cp.active_lease));
    __asm__ volatile("dmb sy" ::: "memory");
    if (old_lease.held) {
        (void)p6c_release(&g_a9clut_cp.cache, &old_lease);
    }
}

/* The single atomic observation fixes BOTH the library slot and the table.
 * All remaining data is immutable for this CP session: every published bank
 * retains a reference even after a switch. Never consult the current menu. */
__attribute__((retain)) int a9clut_cp_read_selection(a9clut_cp_selection *out) {
    uint32_t tag = __atomic_load_n(&g_a9clut_cp.active_library, __ATOMIC_ACQUIRE);
    if (!tag || !out) return 0;
    uint32_t bank = tag & 255u;
    out->bank = bank;
    out->generation = g_a9clut_cp.cache.bank[bank].generation;
    out->strength = g_a9clut_cp.endpoint_pool[bank]->strength;
    cache_copy(out->content_sha256, g_a9clut_cp.published_sha[bank], 32u);
    out->source.slot = (tag >> 8) - 1u;
    out->source.revision = g_a9clut_cp.recipe[bank].revision;
    cache_copy(out->source.uuid, g_a9clut_cp.recipe[bank].uuid, 16u);
    return 1;
}

static void abort_upload_locked(void) {
    if (g_a9clut_cp.upload_active) {
        if (g_a9clut_cp.upload_lease.held == 2u) {
            (void)p6c_abort(&g_a9clut_cp.cache, &g_a9clut_cp.upload_lease);
        }
        g_a9clut_cp.upload_active   = 0u;
        g_a9clut_cp.upload_total    = 0u;
        g_a9clut_cp.upload_received = 0u;
    }
}

/* The known grid ST endpoint is zero for both branches. The other
 * tables need the actual per-invocation stock endpoint before blending. */
static int8_t scale_grid(int8_t sample, uint16_t strength) {
    int32_t n = (int32_t)sample * strength;
    return (int8_t)((n + (n >= 0 ? 50 : -50)) / 100);
}

#ifdef A9CLUT_PILOT_RECORD
/* Only the serialized dispatcher accesses this volatile record. The wire
 * format has no target address. A failed PUT leaves the active bank intact. */
static void record_rpc(const a9clut_rpc_req_hdr *req, a9clut_rpc_reply *rep) {
    uint32_t v = g_a9clut_cp.record_version;
    const uint8_t *current = g_a9clut_cp.record_bytes[v & 1u];
    init_reply(rep, req, A9CLUT_ST_BAD_ARG);
    if (!req->seq) return;
    if (req->op == A9CLUT_OP_RECORD_GET) {
        uint32_t off = req->arg0;
        if (off >= A9CLUT_RECORD_BYTES || req->arg1 || req->arg2 || req->arg3 || req->reserved) return;
        uint32_t n = A9CLUT_RECORD_BYTES - off;
        if (n > 12) n = 12;
        rep->bank = v;
        uint8_t *data = (uint8_t *)rep + offsetof(a9clut_rpc_reply, style_marker);
        rpc_zero(data, 12);
        cache_copy(data, current + off, n);
    } else {
        uint32_t off = req->arg3 & 0xffffu, total = req->arg3 >> 16;
        uint32_t pos = req->reserved, n = req->arg1;
        if (off >= A9CLUT_RECORD_BYTES || !total || total > A9CLUT_RECORD_BYTES - off ||
            pos >= total || !n || n > A9CLUT_RPC_CHUNK_MAX || n > total - pos) return;
        if (req->arg0 != v) { rep->status = A9CLUT_ST_STALE; return; }
        if (v == UINT32_MAX) { rep->status = A9CLUT_ST_STATE; return; }
        uint8_t *stage = g_a9clut_cp.record_bytes[(v + 1u) & 1u];
        if (!pos) {
            /* A new first frame discards any interrupted transaction. */
            g_a9clut_cp.record_slice = req->arg3;
            g_a9clut_cp.record_crc = req->arg2;
            cache_copy(stage, current, A9CLUT_RECORD_BYTES);
        } else if (pos != g_a9clut_cp.record_received || req->arg3 != g_a9clut_cp.record_slice ||
                   req->arg2 != g_a9clut_cp.record_crc) {
            rep->status = A9CLUT_ST_STATE;
            return;
        }
        cache_copy(stage + off + pos, req + 1, n);
        g_a9clut_cp.record_received = pos + n;
        if (pos + n == total) {
            g_a9clut_cp.record_received = 0;
            if (~cache_crc_update(~0u, stage + off, total) != req->arg2) {
                rep->status = A9CLUT_ST_CRC;
                return;
            }
            if (!cache_equal(current + off, stage + off, total)) g_a9clut_cp.record_version = ++v;
        }
        rep->bank = v;
        rep->style_marker = req->arg2;
        rep->gen_lo = pos + n;
        rep->gen_hi = req->arg3;
    }
    rep->status = A9CLUT_ST_OK;
}

#endif

static int valid_request_size(const a9clut_rpc_req_hdr *req, uint32_t size) {
    switch (req->op) {
#ifdef A9CLUT_PILOT_RECORD
    case A9CLUT_OP_RECORD_PUT:
#endif
    case A9CLUT_OP_WRITE:
        return req->arg1 <= A9CLUT_RPC_CHUNK_MAX && size == sizeof(*req) + req->arg1;
    case A9CLUT_OP_COMMIT:         return size == sizeof(a9clut_rpc_commit_req);
    case A9CLUT_OP_SELECT:         return size == sizeof(a9clut_rpc_select_req);
    case A9CLUT_OP_LIBRARY_COMMIT: return size == sizeof(a9clut_library_commit_req);
    case A9CLUT_OP_LIBRARY_SELECT: return size == sizeof(a9clut_library_select_req);
    default:                      return size == sizeof(*req);
    }
}

/* Returns 1 if consumed, 0 to leave the message to the stock dispatcher. */
int32_t a9clut_cp_rpc_dispatch(const void *msg, uint32_t msg_src) {
    if (!msg) return 0;
    /* Fast check for Pilot UIPC v4 memory patch frames (msg[0]=5, msg[1]=0x7E) on MQ 0x90030001 */
    if ((msg_src == A9CLUT_IPC_AP_SRC_ID || msg_src == A9CLUT_IPC_MQ_ID) &&
        ((const uint8_t *)msg)[0] == 5u && ((const uint8_t *)msg)[1] == 0x7Eu) {
        int32_t msg_size = a9clut_cp_msg_size(msg);
        if (a9m3_cp_uipc_v4_handle((const uint8_t *)msg, msg_size))
            return 1;
    }
    if (msg_src != A9CLUT_IPC_AP_SRC_ID) return 0;
#ifdef A9OG_MOVIE_FRAMEWORK
    /* Fast check for Movie-mode Open Gate RPC v1 (msg[0]=5, api_id=0x41F1) */
    if (((const uint8_t *)msg)[0] == 5u &&
        ((uint16_t)((const uint8_t *)msg)[2] | ((uint16_t)((const uint8_t *)msg)[3] << 8)) == 0x41F1u) {
        int32_t msg_size = a9clut_cp_msg_size(msg);
        if (a9og_cp_rpc_handle(msg, msg_size, msg_src))
            return 1;
    }
#endif
    /* Peek only at the prefix already used by the stock receiver/dispatcher.
     * Ordinary traffic never needs the private protocol's size check. */
    const a9clut_rpc_req_hdr *req = (const a9clut_rpc_req_hdr *)msg;
    if (req->msg_type != 5u || req->api_id != A9CLUT_IPC_API_ID)
        return 0;
    int32_t msg_size = a9clut_cp_msg_size(msg);
    if (msg_size < 8 || req->magic != A9CLUT_RPC_MAGIC) return 0;
    if (msg_size < (int32_t)sizeof(*req)) return 1;

    a9clut_rpc_reply rep;
    int size_ok = valid_request_size(req, (uint32_t)msg_size);
    if (!size_ok || !g_a9clut_cp.initialized) {
        init_reply(&rep, req, size_ok ? A9CLUT_ST_NOT_READY : A9CLUT_ST_BAD_ARG);
        try_reply(&rep,msg_src);
        return 1;
    }

    switch (req->op) {
#ifdef A9CLUT_PILOT_RECORD
    case A9CLUT_OP_RECORD_GET:
    case A9CLUT_OP_RECORD_PUT:
        record_rpc(req, &rep);
        break;
#endif
    case A9CLUT_OP_BUILD_ID: {
        init_reply(&rep, req, A9CLUT_ST_OK);
        uint8_t *bytes = (uint8_t *)&rep + offsetof(a9clut_rpc_reply, bank);
        uint8_t nonzero = 0;
        for (unsigned i = 0; i < sizeof(a9clut_cp_build_id); i++) {
            bytes[i] = a9clut_cp_build_id[i];
            nonzero |= bytes[i];
        }
        if (!nonzero) rep.status = A9CLUT_ST_NOT_READY;
        break;
    }
    case A9CLUT_OP_PING:
    case A9CLUT_OP_STATUS: {
        init_reply(&rep, req, A9CLUT_ST_OK);
        break;
    }

    case A9CLUT_OP_ABORT: {
        abort_upload_locked();
        init_reply(&rep, req, A9CLUT_ST_OK);
        break;
    }

    case A9CLUT_OP_OFF: {
        deactivate_active_locked();
        init_reply(&rep, req, A9CLUT_ST_OK);
        break;
    }

    case A9CLUT_OP_BEGIN: {
        uint32_t total = req->arg0;
        if (total != A9CLUT_P3_BASE_BYTES && total != A9CLUT_P3_FULL_BYTES) {
            init_reply(&rep, req, A9CLUT_ST_FORMAT);
            break;
        }
        if (g_a9clut_cp.upload_active) {
            abort_upload_locked();
        }
        p6c_lease l = { 0, 0, 0 };
        int rc = p6c_reserve(&g_a9clut_cp.cache, &l);
        if (rc != P6C_OK) {
            init_reply(&rep, req, A9CLUT_ST_BUSY);
            break;
        }
        g_a9clut_cp.upload_active   = 1u;
        g_a9clut_cp.upload_total    = total;
        g_a9clut_cp.upload_received = 0u;
        g_a9clut_cp.upload_lease    = l;

        init_reply(&rep, req, A9CLUT_ST_OK);
        rep.bank   = l.slot;
        rep.gen_lo = (uint32_t)l.generation;
        rep.gen_hi = (uint32_t)(l.generation >> 32);
        break;
    }

    case A9CLUT_OP_WRITE: {
        if (!g_a9clut_cp.upload_active) {
            init_reply(&rep, req, A9CLUT_ST_STATE);
            break;
        }
        uint32_t off = req->arg0;
        uint32_t len = req->arg1;
        if (len == 0u || len > A9CLUT_RPC_CHUNK_MAX ||
            off > g_a9clut_cp.upload_total || len > g_a9clut_cp.upload_total - off) {
            init_reply(&rep, req, A9CLUT_ST_BAD_ARG);
            break;
        }
        /* The AP sends a contiguous stream. A later fragment cannot prove
         * the missing prefix arrived, even if a previous upload used this buffer. */
        if (off != g_a9clut_cp.upload_received) {
            abort_upload_locked();
            init_reply(&rep, req, A9CLUT_ST_STATE);
            break;
        }
        const a9clut_rpc_write_req *wreq = (const a9clut_rpc_write_req *)msg;
        cache_copy(g_a9clut_cp.stage_buf + off, wreq->data, len);
        g_a9clut_cp.upload_received += len;
        init_reply(&rep, req, A9CLUT_ST_OK);
        rep.bank = g_a9clut_cp.upload_lease.slot;
        break;
    }

    case A9CLUT_OP_LIBRARY_COMMIT:
    case A9CLUT_OP_COMMIT: {
        if (!g_a9clut_cp.upload_active || g_a9clut_cp.upload_received != g_a9clut_cp.upload_total) {
            abort_upload_locked();
            init_reply(&rep, req, A9CLUT_ST_STATE);
            break;
        }
        const a9clut_rpc_commit_req *creq = (const a9clut_rpc_commit_req *)msg;
        const a9clut_p3_header *header = (const a9clut_p3_header *)g_a9clut_cp.stage_buf;
        const a9clut_library_source *source = NULL;
        if (req->op == A9CLUT_OP_LIBRARY_COMMIT) {
            if (req->reserved != sizeof(a9clut_library_commit_req) || creq->flags != 1u) {
                abort_upload_locked();
                init_reply(&rep, req, A9CLUT_ST_BAD_ARG);
                break;
            }
            source = &((const a9clut_library_commit_req *)msg)->source;
            if (g_a9clut_cp.last_serial==LIVE_SERIAL_MAX || req->seq>LIVE_SERIAL_MAX) {
                abort_upload_locked();
                init_reply(&rep, req, A9CLUT_ST_STATE);
                break;
            }
            if (source->slot >= A9CLUT_LIBRARY_SLOTS || !source->revision ||
                source->revision != header->revision || !cache_equal(source->uuid, header->uuid, 16u)) {
                abort_upload_locked();
                init_reply(&rep, req, A9CLUT_ST_BAD_ARG);
                break;
            }
        }
        uint32_t crc = ~cache_crc_update(~0u, g_a9clut_cp.stage_buf, g_a9clut_cp.upload_total);
        if (crc != creq->expected_crc) {
            abort_upload_locked();
            init_reply(&rep, req, A9CLUT_ST_CRC);
            break;
        }
        /* Only the linked target profile can supply fixed factory ST. Never
         * learn it from current user adjustments or an earlier upload. */
        const a9clut_st_baseline *base = creq->strength == 100u ? NULL : a9clut_cp_fixed_st;
        int deferred = source && creq->strength < 100u && !base;
        if (!p6_strength_valid(creq->strength) || (creq->strength != 100u && !base && !deferred)) {
            int32_t why = p6_strength_valid(creq->strength)
                        ? A9CLUT_ST_NOT_READY : A9CLUT_ST_BAD_ARG;
            abort_upload_locked();
            init_reply(&rep, req, why);
            break;
        }
        uint32_t bank = g_a9clut_cp.upload_lease.slot;
        a9clut_bank_payload *bp = g_a9clut_cp.endpoint_pool[bank];
        if (!bp) {
            bp = (a9clut_bank_payload *)a9clut_cp_malloc((uint32_t)sizeof(a9clut_bank_payload));
            if (!bp) {
                abort_upload_locked();
                init_reply(&rep, req, A9CLUT_ST_NO_MEM);
                break;
            }
            g_a9clut_cp.endpoint_pool[bank] = bp;
        }

        int32_t mrc = a9clut_materialize_bank(g_a9clut_cp.stage_buf, g_a9clut_cp.upload_total,
                                              base, deferred ? 100u : creq->strength, bp);
        if (mrc != A9CLUT_ST_OK) {
            abort_upload_locked();
            init_reply(&rep, req, mrc);
            break;
        }

        bp->deferred_strength = (uint8_t)deferred;
        bp->strength = creq->strength;
        if (deferred && bp->has_grid) {
            for (unsigned i = 0; i < A9CLUT_P3_GRID_BRANCH_BYTES; ++i) {
                bp->photo_grid[i] = scale_grid(bp->photo_grid[i], bp->strength);
                bp->live_grid[i] = scale_grid(bp->live_grid[i], bp->strength);
            }
        }
        /* Neither legacy marker consumers (including isolated photo binding)
         * nor the extended global Gamma reader can see the author endpoint. */
        g_a9clut_cp.bank_pool[bank] = deferred ? NULL : bp;
        uint32_t row_photo = A9CLUT_CP_GAMMA_STOCK_ROWS + bank * 2u;
        uint32_t row_live  = row_photo + 1u;
        for (uint32_t c = 0; c < A9CLUT_CP_GAMMA_COLS; c++) {
            a9clut_gamma_table[row_photo][c] = deferred ? 0u : (uint32_t)(uintptr_t)bp->photo_gamma[c];
            a9clut_gamma_table[row_live][c] = deferred ? 0u : (uint32_t)(uintptr_t)bp->live_gamma;
        }
        cache_copy(g_a9clut_cp.published_sha[bank],
                   g_a9clut_cp.stage_buf + offsetof(a9clut_p3_header, content_sha256), 32u);
        g_a9clut_cp.recipe[bank].revision = header->revision;
        cache_copy(g_a9clut_cp.recipe[bank].uuid, header->uuid, 16u);
        __asm__ volatile("dmb sy" ::: "memory");

        /* The packet carries only a slot number and the ISP may retain grid
         * pointers after the color function returns. Its last use is unknown.
         * Keep the initial publication reference until a fresh CP boot. Only
         * unpublished/aborted slots can be reused in this experimental profile. */
        p6c_lease pub = g_a9clut_cp.upload_lease;
        g_a9clut_cp.upload_active   = 0u;
        g_a9clut_cp.upload_total    = 0u;
        g_a9clut_cp.upload_received = 0u;
        rpc_zero(&g_a9clut_cp.upload_lease, (uint32_t)sizeof(g_a9clut_cp.upload_lease));

        if (p6c_publish(&g_a9clut_cp.cache, &pub) != P6C_OK) {
            g_a9clut_cp.bank_pool[bank] = NULL;
            rpc_zero(a9clut_gamma_table[row_photo], 2u * sizeof(a9clut_gamma_table[0]));
            (void)p6c_abort(&g_a9clut_cp.cache, &pub);
            init_reply(&rep, req, A9CLUT_ST_STALE);
            break;
        }

        uint64_t pub_gen = pub.generation;
        int32_t act_rc = A9CLUT_ST_OK;
        if (creq->flags & 1u) {
            act_rc = activate_bank_locked(bank, pub_gen, NULL, source, req->seq);
        }

        init_reply(&rep, req, act_rc);
        if (source && act_rc==A9CLUT_ST_OK) rep.style_marker |= g_a9clut_cp.last_serial<<8;
        rep.bank   = bank;
        rep.gen_lo = (uint32_t)pub_gen;
        rep.gen_hi = (uint32_t)(pub_gen >> 32);
        break;
    }

    case A9CLUT_OP_LIBRARY_SELECT:
    case A9CLUT_OP_SELECT: {
        int has_source = req->op == A9CLUT_OP_LIBRARY_SELECT;
        if (req->reserved != (has_source ? sizeof(a9clut_library_select_req) : sizeof(a9clut_rpc_select_req)) ||
            req->arg1 > 100u || !p6_strength_valid((uint16_t)req->arg1)) {
            init_reply(&rep, req, A9CLUT_ST_BAD_ARG);
            break;
        }
        uint32_t bank = req->arg0;
        const a9clut_library_source *source = has_source ? &((const a9clut_library_select_req *)msg)->source : NULL;
        if (source && (source->slot >= A9CLUT_LIBRARY_SLOTS || !source->revision)) {
            init_reply(&rep, req, A9CLUT_ST_BAD_ARG);
            break;
        }
        uint64_t gen  = (uint64_t)req->arg2 | ((uint64_t)req->arg3 << 32);
        int32_t rc = activate_bank_locked(bank, gen, (const a9clut_rpc_select_req *)msg, source, req->seq);
        init_reply(&rep, req, rc);
        if (source && rc==A9CLUT_ST_OK) rep.style_marker |= g_a9clut_cp.last_serial<<8;
        break;
    }

    default:
        init_reply(&rep, req, A9CLUT_ST_BAD_ARG);
        break;
    }

    try_reply(&rep,msg_src);
    return 1;
}
