#include "ap_clut.h"
#include "ap_worker_clock.h"
#include "p6_blend.h"
#include "cache_common.h"
#include "photo_look_packet.h"

/* ============================================================================
 * Sony A9M3 (4.00) AP <-> CP RPC Transport & Generation-Coalesced Owner Worker
 * Transport: factory no-reply send, independently observed private 32-byte ACK.
 * ============================================================================ */

static a9clut_ap_state g_a9clut_ap;
enum { AP_REPLY_UNCERTAIN = -900 }; /* local transport outcome, never returned by the CP */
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

static uint32_t power_session(void) {
    return __atomic_load_n(&g_a9clut_ap.cp_session, __ATOMIC_ACQUIRE);
}
#ifdef A9CLUT_NATIVE_SCALARS
/* A cold start must never read storage on the mode or shooting thread.
 * Publish only a verified saved slot; moving the cursor is not activation. */
int a9clut_saved_still_values(int16_t out[8]) {
    uint32_t expected = 0;
    if (!out || !__atomic_compare_exchange_n(&g_a9clut_ap.lock, &expected, 1u, 0,
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0;
    uint32_t slot = g_a9clut_ap.cached_committed_slot;
    int ready = g_a9clut_ap.initialized && g_a9clut_ap.metadata_valid &&
        slot < P4L_SLOTS && (g_a9clut_ap.cached_mask & (1u << slot)) &&
        p6_settings_valid(&g_a9clut_ap.cached_settings[slot]);
    if (ready) a9clut_still_adj(g_a9clut_ap.cached_defaults[slot],
                               &g_a9clut_ap.cached_settings[slot], out);
    ap_unlock();
    return ready;
}
#else
/* Protected by the AP state lock, independent of the resident directory.
 * Only the serialized worker publishes the full table + library identity. */
static uint32_t frame_hidden;
/* Take a consistent copy without waiting or performing I/O. The
 * ordinary still-mode entry may consume it; it is not a per-exposure callback. */
int a9clut_ap_frame_selection(a9clut_frame_look *out, a9clut_library_source *library) {
    uint32_t expected = 0;
    if (!out || !__atomic_compare_exchange_n(&g_a9clut_ap.lock, &expected, 1u, 0,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0;
    int ready = !frame_hidden && __atomic_load_n(&g_a9clut_ap.cp_synced, __ATOMIC_ACQUIRE) &&
        g_a9clut_ap.active_session == __atomic_load_n(&g_a9clut_ap.cp_session, __ATOMIC_ACQUIRE) &&
        a9clut_is_custom_marker(g_a9clut_ap.active_marker) && g_a9clut_ap.active_generation;
    if (ready) {
        out->generation = g_a9clut_ap.active_generation;
        out->marker = g_a9clut_ap.active_marker;
        out->bank = a9clut_marker_to_bank(out->marker);
        cache_copy(out->values, g_a9clut_ap.active_adj, sizeof(out->values));
        cache_copy(out->content_sha256, g_a9clut_ap.active_content_sha256,
                   sizeof(out->content_sha256));
        out->strength = g_a9clut_ap.active_strength;
        out->session = g_a9clut_ap.active_session;
        if (library) {
            library->slot = g_a9clut_ap.active_slot;
            library->revision = g_a9clut_ap.active_revision;
            cache_copy(library->uuid,g_a9clut_ap.active_uuid,sizeof(library->uuid));
        }
    }
    ap_unlock();
    return ready;
}
int a9clut_ap_frame_look(a9clut_frame_look *out) {
    return a9clut_ap_frame_selection(out,NULL);
}

static uint32_t next_seq(void) {
    uint32_t s = __atomic_add_fetch(&g_a9clut_ap.rpc_seq, 1u, __ATOMIC_ACQ_REL);
    return s ? s : __atomic_add_fetch(&g_a9clut_ap.rpc_seq, 1u, __ATOMIC_ACQ_REL);
}

/* Private replies are observed by the existing imaging receiver. Never ask
 * the factory sender to hold its imaging-wide mutex until a private ACK. */
#include "ap_reply_mailbox.h"
static a9clut_mailbox private_reply;
extern int32_t clut_recv_imaging(uint32_t, void **, uint32_t);
extern uint32_t clut_received_size(const void *);
extern uint32_t clut_received_source(const void *);
__attribute__((retain)) int32_t a9clut_recv_imaging(uint32_t queue, void **out, uint32_t timeout) {
    int32_t rc=clut_recv_imaging(queue,out,timeout);
    if (!rc && queue==0x80020002u && out && *out &&
        __atomic_load_n(&private_reply.state,__ATOMIC_ACQUIRE)==MB_WAIT &&
        clut_received_source(*out)==A9CLUT_IPC_MQ_ID &&
        clut_received_size(*out)==sizeof(a9clut_rpc_reply))
        (void)mb_deliver(&private_reply,*out,sizeof(a9clut_rpc_reply));
    return rc;  /* original receiver retains ownership, including of private replies */
}

static uint64_t rpc_millis(void) {
    long ts[2]={0};
    register long x8 __asm__("x8")=113;
    register long x0 __asm__("x0")=1;
    register long x1 __asm__("x1")=(long)ts;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8),"r"(x1) : "memory");
    return x0==0 ? 1u+(uint64_t)ts[0]*1000u+(uint64_t)ts[1]/1000000u : 0;
}

static int32_t rpc_call(const void *req, size_t req_len, a9clut_rpc_reply *rep, uint32_t session) {
    if (session != power_session()) return A9CLUT_ST_NOT_READY;
    const a9clut_rpc_req_hdr *hdr = (const a9clut_rpc_req_hdr *)req;
    ap_zero(rep, sizeof(*rep));
    uint64_t start=rpc_millis();
    if (!start || !mb_begin(&private_reply,hdr->seq,hdr->op)) return AP_REPLY_UNCERTAIN;
    clut_exec_infra_cmd(A9CLUT_IPC_MQ_ID, req, req_len, 0, NULL, 0);
    for (unsigned i=0;i<=200;i++) {
        uint64_t now=rpc_millis();
        if (session!=power_session() || now<start || now-start>=1000u) break;
        if (mb_take(&private_reply,rep))
            return session==power_session() ? rep->status : A9CLUT_ST_NOT_READY;
        if (i!=200) (void)clut_usleep(5000u);
    }
    mb_expire(&private_reply);
    return AP_REPLY_UNCERTAIN;
}

/* The peer can change before synchronous RPC returns. Stop admitting NEW
 * ordinary settings sources before sending; previously frozen sources keep
 * their own identity. Never hold the AP lock across transport. */
static int32_t selection_rpc(const a9clut_rpc_req_hdr *req, size_t len,
                             a9clut_rpc_reply *rep, uint32_t session) {
    ap_lock();
    uint32_t was_hidden = frame_hidden;
    frame_hidden = 1u;
    ap_unlock();
    int32_t rc = rpc_call(req, len, rep, session);
    /* An explicit CP rejection before activation preserves the old selection.
     * Stale/ambiguous replies must not revalidate it. A successful call stays
     * hidden until the worker publishes the matching bank, digest and slot. */
    if (req->op != A9CLUT_OP_OFF &&
        (rc == A9CLUT_ST_BAD_ARG || rc == A9CLUT_ST_BUSY || rc == A9CLUT_ST_NOT_READY ||
         rc == A9CLUT_ST_STATE || rc == A9CLUT_ST_FORMAT || rc == A9CLUT_ST_CRC ||
         rc == A9CLUT_ST_NO_MEM)) {
        ap_lock();
        if (session == power_session()) frame_hidden = was_hidden;
        ap_unlock();
    }
    return rc;
}

/* ---------- Synchronous RPC Primitives ---------- */

/* Explicit worker diagnostic only. No menu, boot or capture callback calls this. */
__attribute__((retain)) int32_t a9clut_ap_read_cp_build_id(uint8_t out[16]) {
    if (!out) return A9CLUT_ST_BAD_ARG;
    a9clut_rpc_req_hdr req = {0};
    a9clut_rpc_reply rep;
    req.msg_type = 5;
    req.op = A9CLUT_OP_BUILD_ID;
    req.api_id = A9CLUT_IPC_API_ID;
    req.magic = A9CLUT_RPC_MAGIC;
    req.seq = next_seq();
    int32_t rc = rpc_call(&req, sizeof(req), &rep, power_session());
    if (rc != A9CLUT_ST_OK) return rc;
    const uint8_t *bytes = (const uint8_t *)&rep + offsetof(a9clut_rpc_reply, bank);
    uint8_t nonzero = 0;
    for (unsigned i = 0; i < 16; i++) nonzero |= bytes[i];
    if (!nonzero) return AP_REPLY_UNCERTAIN;
    cache_copy(out, bytes, 16);
    return A9CLUT_ST_OK;
}

int32_t a9clut_ap_ipc_ping(uint32_t *out_active_marker) {
    a9clut_rpc_req_hdr req;
    a9clut_rpc_reply rep;
    ap_zero(&req, sizeof(req));
    req.msg_type = 5u;
    req.op       = A9CLUT_OP_PING;
    req.api_id   = A9CLUT_IPC_API_ID;
    req.magic    = A9CLUT_RPC_MAGIC;
    req.seq      = next_seq();

    int32_t rc = rpc_call(&req, sizeof(req), &rep, power_session());
    if (rc == A9CLUT_ST_OK && out_active_marker) {
        *out_active_marker = rep.style_marker;
    }
    return rc;
}

static int32_t select_in_session(uint32_t bank, uint64_t gen, const uint8_t sha[32],
                                 uint16_t strength, uint32_t *out_marker, uint32_t session,
                                 const a9clut_library_source *library) {
    a9clut_library_select_req wire = {0};
    a9clut_rpc_select_req *reqp = &wire.table;
    size_t size = library ? sizeof(wire) : sizeof(*reqp);
    a9clut_rpc_reply rep;
    reqp->hdr.msg_type = 5u;
    reqp->hdr.op       = library ? A9CLUT_OP_LIBRARY_SELECT : A9CLUT_OP_SELECT;
    reqp->hdr.api_id   = A9CLUT_IPC_API_ID;
    reqp->hdr.magic    = A9CLUT_RPC_MAGIC;
    reqp->hdr.seq      = next_seq();
    reqp->hdr.arg0     = bank;
    reqp->hdr.arg1     = strength;
    reqp->hdr.arg2     = (uint32_t)gen;
    reqp->hdr.arg3     = (uint32_t)(gen >> 32);
    reqp->hdr.reserved = size;
    cache_copy(reqp->content_sha256, sha, sizeof(reqp->content_sha256));
    if (library) wire.source = *library;

    int32_t rc = selection_rpc(&wire.table.hdr, size, &rep, session);
    if (rc == A9CLUT_ST_OK && (bank >= A9CLUT_MAX_BANKS || !gen || rep.bank != bank ||
        rep.style_marker != a9clut_bank_to_marker(bank) || rep.gen_lo != (uint32_t)gen ||
        rep.gen_hi != (uint32_t)(gen >> 32))) return AP_REPLY_UNCERTAIN;
    if (rc == A9CLUT_ST_OK && out_marker) {
        *out_marker = rep.style_marker;
    }
    return rc;
}

static int32_t off_in_session(uint32_t session) {
    a9clut_rpc_req_hdr req;
    a9clut_rpc_reply rep;
    ap_zero(&req, sizeof(req));
    req.msg_type = 5u;
    req.op       = A9CLUT_OP_OFF;
    req.api_id   = A9CLUT_IPC_API_ID;
    req.magic    = A9CLUT_RPC_MAGIC;
    req.seq      = next_seq();
    int32_t rc = selection_rpc(&req, sizeof(req), &rep, session);
    if (rc == A9CLUT_ST_OK && (rep.style_marker || rep.bank != UINT32_MAX || rep.gen_lo || rep.gen_hi))
        return AP_REPLY_UNCERTAIN;
    return rc;
}

int32_t a9clut_ap_ipc_off(void) { return off_in_session(power_session()); }

/* The single owner worker is the only reader/writer. A publication stays
 * resident until CP restarts; keep its identity for as long as it can be
 * selected. Power callbacks only advance the session and clear cp_synced. */
static struct {
    uint64_t generation;  /* zero means empty */
    uint32_t session;
    uint8_t content_sha256[32];
    uint16_t strength;
} resident[A9CLUT_MAX_BANKS];

static void invalidate_cp_cache(void) { ap_zero(resident, sizeof(resident)); }

static uint32_t find_cp_cache(const uint8_t sha[32], uint16_t strength, uint32_t session) {
    for (uint32_t i = 0; i < A9CLUT_MAX_BANKS; i++) {
        if (resident[i].generation && resident[i].session == session &&
            cache_equal(resident[i].content_sha256, sha, 32u) &&
            resident[i].strength == strength) return i;
    }
    return A9CLUT_MAX_BANKS;
}

static int32_t upload_in_session(const p4_json_result *res, const p6_settings *st,
                                 uint32_t activate, uint32_t *out_bank,
                                 uint32_t *out_marker, uint64_t *out_gen, uint32_t session,
                                 const a9clut_library_source *library) {
    if (!res || !st || res->envelope_bytes < A9CLUT_P3_BASE_BYTES ||
        res->envelope_bytes > A9CLUT_P3_FULL_BYTES) {
        return A9CLUT_ST_BAD_ARG;
    }

    /* Native slider values travel in frame snapshots; only content and strength
     * determine the immutable CP tables. Confirm their identity before applying a new edit. */
    if (activate && __atomic_load_n(&g_a9clut_ap.cp_synced, __ATOMIC_ACQUIRE)) {
        uint32_t bank = find_cp_cache(res->content_sha256, st->strength, session);
        if (bank < A9CLUT_MAX_BANKS) {
            uint64_t gen = resident[bank].generation;
            uint32_t mk = 0;
            int32_t src = select_in_session(bank, gen, res->content_sha256, st->strength, &mk, session, library);
            if (session != power_session()) return A9CLUT_ST_NOT_READY;
            if (src == A9CLUT_ST_OK) {
                if (out_bank)   *out_bank   = bank;
                if (out_marker) *out_marker = mk;
                if (out_gen)    *out_gen    = gen;
                return A9CLUT_ST_OK;
            }
            if (src != A9CLUT_ST_STALE) return src;
            resident[bank].generation = 0;
            /* The peer contradicted our directory. Do not supply old camera
             * settings if the following replacement upload cannot complete. */
            __atomic_store_n(&g_a9clut_ap.cp_synced, 0u, __ATOMIC_RELEASE);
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
        rc = rpc_call(&breq, sizeof(breq), &rep, session);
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
        rc = rpc_call(&wreq, sizeof(wreq.hdr) + chunk, &rep, session);
        if (rc != A9CLUT_ST_OK) return rc;
    }

    /* 3. COMMIT the tables. Keep the reserved wire bytes zero. */
    a9clut_library_commit_req wire = {0};
    a9clut_rpc_commit_req *creq = &wire.table;
    size_t size = library ? sizeof(wire) : sizeof(*creq);
    creq->hdr.msg_type = 5u;
    creq->hdr.op       = library ? A9CLUT_OP_LIBRARY_COMMIT : A9CLUT_OP_COMMIT;
    creq->hdr.api_id   = A9CLUT_IPC_API_ID;
    creq->hdr.magic    = A9CLUT_RPC_MAGIC;
    creq->hdr.seq      = next_seq();
    if (library) { wire.source = *library; creq->hdr.reserved = size; }
    creq->strength     = st->strength;
    creq->flags        = activate ? 1u : 0u;
    creq->expected_crc = ~cache_crc_update(~0u, res->envelope, res->envelope_bytes);

    rc = activate ? selection_rpc(&creq->hdr, size, &rep, session)
                  : rpc_call(&wire, size, &rep, session);
    if (rc != A9CLUT_ST_OK) return rc;

    uint64_t gen = (uint64_t)rep.gen_lo | ((uint64_t)rep.gen_hi << 32);
    if (session != power_session()) return A9CLUT_ST_NOT_READY;
    if (rep.bank >= A9CLUT_MAX_BANKS || !gen || (activate && rep.style_marker != a9clut_bank_to_marker(rep.bank)))
        return AP_REPLY_UNCERTAIN;
    resident[rep.bank].session = session;
    cache_copy(resident[rep.bank].content_sha256,
               res->envelope + offsetof(a9clut_p3_header, content_sha256), 32u);
    resident[rep.bank].strength = st->strength;
    resident[rep.bank].generation = gen;

    if (out_bank)   *out_bank   = rep.bank;
    if (out_marker) *out_marker = rep.style_marker;
    if (out_gen)    *out_gen    = gen;
    return A9CLUT_ST_OK;
}

int32_t a9clut_ap_ipc_upload(const p4_json_result *res, const p6_settings *st,
                             uint32_t activate, uint32_t *out_bank,
                             uint32_t *out_marker, uint64_t *out_gen) {
    return upload_in_session(res, st, activate, out_bank, out_marker, out_gen, power_session(), NULL);
}

#endif

/* ---------- Backend Initialization & Worker State Machine ---------- */

static int32_t sync_meta_from(p4l_context *ctx) {
    int16_t defaults[P4L_SLOTS][8];
    int32_t rc = ctx->ready ? p4_library_snapshot_defaults(ctx, &g_ap_snap_buf, defaults) : P4L_UNCERTAIN;
    ap_lock();
    if (rc == P4L_OK) {
#ifdef A9CLUT_NATIVE_SCALARS
        g_a9clut_ap.cached_generation = g_ap_snap_buf.generation;
#endif
        for (uint32_t i = 0u; i < P4L_SLOTS; i++) {
            g_a9clut_ap.cached_settings[i] = g_ap_snap_buf.settings[i];
            cache_copy(g_a9clut_ap.cached_defaults[i], defaults[i], sizeof(defaults[i]));
            cache_copy(g_a9clut_ap.cached_names[i], g_ap_snap_buf.slot[i].id.name,
                       sizeof(g_a9clut_ap.cached_names[i]));
        }
        __atomic_store_n(&g_a9clut_ap.cached_committed_slot,
                         g_ap_snap_buf.committed_slot, __ATOMIC_RELEASE);
        __atomic_store_n(&g_a9clut_ap.cached_mask,
                         g_ap_snap_buf.mask, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_a9clut_ap.metadata_valid, rc == P4L_OK, __ATOMIC_RELEASE);
    ap_unlock();
    return rc;
}

/* Copy one published UI row together. No storage calls and no CP traffic. */
static void copy_slot_locked(a9clut_ui_state *ui, uint32_t slot) {
#ifdef A9CLUT_NATIVE_SCALARS
    ui->shown_generation = g_a9clut_ap.cached_generation;
#endif
    ui->occupied_mask = g_a9clut_ap.cached_mask;
    if (slot < P4L_SLOTS && (ui->occupied_mask & (1u << slot))) {
        ui->edit_settings = g_a9clut_ap.cached_settings[slot];
        cache_copy(ui->focused_name, g_a9clut_ap.cached_names[slot], sizeof(ui->focused_name));
        ui->focused_name[sizeof(ui->focused_name) - 1] = 0;
        cache_copy(ui->slot_defaults, g_a9clut_ap.cached_defaults[slot], sizeof(ui->slot_defaults));
    } else {
        p6_settings_reset(&ui->edit_settings);
        ui->focused_name[0] = 0;
        ap_zero(ui->slot_defaults, sizeof(ui->slot_defaults));
    }
}

void a9clut_ui_load_slot_settings(a9clut_ui_state *ui, uint32_t slot) {
    ap_lock();
    copy_slot_locked(ui, slot);
    ap_unlock();
}

/* Native Sony sequence manager async job (exact layout verified in a9csnd) */
#define A9CLUT_JOB_MAGIC 0x434C5554u

typedef struct {
    uintptr_t *vtable;
    uint32_t   base_pad[4];
    uintptr_t  private_vtable[7];
    uint32_t   magic, owner;
} a9clut_seq_job;

/* The callback owner identifies a native job; request generations identify
 * individual edits. An obsolete callback can never claim a newer job. */
static uint32_t owner, executing, running_ticket, detached, initializing;
static uint32_t completed_ticket, storage_ticket, metadata_ticket;
static uint32_t needs_housekeeping;  /* normal worker recovery follows a read-only bootstrap */
static uint32_t revert_if_save_fails;  /* pending save ticket, set only by explicit MENU */
static int32_t completed_result, storage_result, metadata_result;
static uint64_t queued_at, started_at;
static int is_storage(uint32_t k) {
    return (k >= A9CLUT_REQ_SCAN && k <= A9CLUT_REQ_DELETE) || k == A9CLUT_REQ_IMPORT_EMPTY;
}

int32_t a9clut_selector_read_cache(a9clut_ui_state *ui) {
    ap_lock();
    /* Storage requests cannot be replaced while queued or executing.
     * Detaching the wait screen does not release the write owner. */
    uint32_t kind = g_a9clut_ap.pending_req.kind;
    int32_t rc = P4L_UNCERTAIN;
    if (owner && (kind == A9CLUT_REQ_IMPORT || kind == A9CLUT_REQ_IMPORT_EMPTY ||
                  kind == A9CLUT_REQ_DELETE)) {
        rc = P4L_BUSY;
    } else if (g_a9clut_ap.initialized &&
               __atomic_load_n(&g_a9clut_ap.metadata_valid, __ATOMIC_ACQUIRE)) {
        ui->focused_slot = ui->saved_slot = g_a9clut_ap.cached_committed_slot;
        copy_slot_locked(ui, ui->saved_slot);
        ui->saved_settings = ui->edit_settings;
        ui->entry_rpc_seq = __atomic_load_n(&g_a9clut_ap.rpc_seq, __ATOMIC_ACQUIRE);
        rc = P4L_OK;
    }
    ap_unlock();
    return rc;
}

static int32_t run_request(a9clut_worker_req req);

static void record_result(const a9clut_worker_req *req, int32_t rc) {
    completed_ticket = req->gen; completed_result = rc;
    if (is_storage(req->kind)) { storage_ticket = req->gen; storage_result = rc; }
    if (req->kind == A9CLUT_REQ_METADATA) { metadata_ticket = req->gen; metadata_result = rc; }
    g_a9clut_ap.last_error = rc;
}
static void release_job(void) {
    revert_if_save_fails = 0;
    owner = executing = running_ticket = detached = g_a9clut_ap.worker_queued = 0;
    g_a9clut_ap.worker_state = g_a9clut_ap.last_error < 0 ? A9CLUT_WST_ERROR : A9CLUT_WST_DONE;
}
static void cancel_waiting(uint32_t id, int32_t rc) {
    ap_lock();
    if (id && owner == id && !executing) {
        record_result(&g_a9clut_ap.pending_req, rc);
        g_a9clut_ap.req_pending = 0; release_job();
    }
    ap_unlock();
}
void a9clut_metadata_drop_ticket(uint32_t ticket) {
    /* Metadata always owns a fresh native job. Running reads may warm the
     * cache; no worker, including a late completion, ever writes UI state. */
    cancel_waiting(ticket, P4L_CANCELED);
}
void a9clut_storage_drop_ticket(uint32_t ticket) {
    /* A storage request can replace a queued preview. Its request ticket
     * then differs from the native job owner. Never stop an executing job. */
    ap_lock();
    const a9clut_worker_req *req = &g_a9clut_ap.pending_req;
    if (ticket && !executing && g_a9clut_ap.req_pending && req->gen == ticket &&
        is_storage(req->kind)) {
        record_result(req, P4L_CANCELED);
        g_a9clut_ap.req_pending = 0; release_job();
    }
    ap_unlock();
}
static void abandon(a9clut_seq_job *j) {
    if (j && j->magic == A9CLUT_JOB_MAGIC) cancel_waiting(j->owner, P4L_CANCELED);
}
static void clut_job_destroy(a9clut_seq_job *j) {
    if (j && j->magic == A9CLUT_JOB_MAGIC) {
        abandon(j); j->magic = 0; clut_native_base_destroy(j);
    }
}
static void clut_job_delete(a9clut_seq_job *j) {
    if (!j) return;
    clut_job_destroy(j); clut_native_sized_delete(j, sizeof(*j));
}
static void clut_job_execute(a9clut_seq_job *j) {
    if (!j || j->magic != A9CLUT_JOB_MAGIC) return;
    uint32_t id = j->owner;
    uint64_t now = now_seconds();
    ap_lock();
    if (owner != id || executing) { ap_unlock(); return; }
    executing = 1;
    for (;;) {
        a9clut_worker_req req = g_a9clut_ap.pending_req;
        int revert_on_failure = req.gen == revert_if_save_fails;
        revert_if_save_fails = 0;
        g_a9clut_ap.req_pending = 0;
        if (req.session != power_session() || !now || (now >= queued_at && now - queued_at >= 15u)) {
            record_result(&req, P4L_CANCELED); release_job(); ap_unlock(); return;
        }
        running_ticket = req.gen; started_at = now;
        g_a9clut_ap.selected_card = req.card_index;
        ap_unlock();
        int32_t rc = run_request(req);
        if (rc < 0 && revert_on_failure) {
            ap_lock();
            int revert = !detached && !g_a9clut_ap.req_pending && req.session == power_session();
            ap_unlock();
            if (revert) {
                /* MENU arrived before we claimed the save. Retain its result,
                 * but preview the selection the index actually contains. */
                a9clut_worker_req cancel = { .kind = A9CLUT_REQ_REVERT, .session = req.session };
                (void)run_request(cancel);
            }
        }
        now = now_seconds();
        ap_lock();
        record_result(&req, rc);
        if (!g_a9clut_ap.req_pending) { release_job(); ap_unlock(); return; }
    }
}
static void schedule(uint32_t id) {
    void *mgr = clut_native_manager_get();
    a9clut_seq_job *j = mgr ? clut_malloc(sizeof(*j)) : NULL;
    if (!j) { cancel_waiting(id, P4L_IO); return; }
    ap_zero(j, sizeof(*j));
    clut_native_base_construct(j);
    j->private_vtable[0] = 0u;
    j->private_vtable[1] = a9clut_get_aslr_base() + 0x0544fbb8u;
    j->private_vtable[2] = (uintptr_t)clut_job_destroy;
    j->private_vtable[3] = (uintptr_t)clut_job_delete;
    j->private_vtable[4] = (uintptr_t)clut_job_execute;
    j->private_vtable[5] = (uintptr_t)abandon;
    j->private_vtable[6] = (uintptr_t)abandon;
    j->vtable = &j->private_vtable[2];
    j->magic = A9CLUT_JOB_MAGIC; j->owner = id;
    clut_native_register(mgr, j, 0x1a6u, 0, 1);
}

static int32_t recover_library(p4l_context *ctx, int metadata_only) {
    int32_t rc = metadata_only ? a9clut_ap_recover_metadata(ctx) : p4_library_recover(ctx);
    if (rc == P4L_OK) needs_housekeeping = metadata_only;
    else __atomic_store_n(&g_a9clut_ap.metadata_valid, 0u, __ATOMIC_RELEASE);
    return rc;
}

static int32_t backend_init(int metadata_only) {
    ap_lock();
    if (g_a9clut_ap.initialized) {
        ap_unlock();
        return P4L_OK;
    }
    if (initializing) { ap_unlock(); return P4L_BUSY; }
    initializing = 1; ap_unlock();
    p4l_context *ctx = clut_malloc(p4_library_context_bytes());
    p4l_ports ports;
    a9clut_ap_fill_ports(&ports, &g_a9clut_ap.selected_card);
    int32_t rc = ctx ? p4_library_init(ctx, &ports) : P4L_IO;
    if (rc == P4L_OK) rc = recover_library(ctx, metadata_only);
    if (rc == P4L_OK) rc = sync_meta_from(ctx);
    if (rc != P4L_OK && ctx) clut_free(ctx);
    ap_lock();
    if (rc == P4L_OK) {
        g_a9clut_ap.active_slot = P4L_OFF_SLOT;
        p6_settings_reset(&g_a9clut_ap.active_settings);
        g_a9clut_ap.lib_ctx = ctx;
        __atomic_store_n(&g_a9clut_ap.initialized, 1u, __ATOMIC_RELEASE);
    }
    initializing = 0; ap_unlock();
    return rc;
}

int32_t a9clut_ap_backend_init(void) {
    return backend_init(0);
}

static int32_t apply_slot(uint32_t slot, const p6_settings *st, int is_commit, uint32_t session) {
#ifdef A9CLUT_NATIVE_SCALARS
    p4l_context *ctx = g_a9clut_ap.lib_ctx;
    if (!is_commit || session != power_session() || !ctx->ready) return P4L_CANCELED;
    if (slot >= P4L_SLOTS || !(ctx->current.mask & (1u << slot))) return P4L_NOTFOUND;
    return p6_library_commit(ctx, slot, &ctx->current.slot[slot].id, st);
#else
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
    _Static_assert(P4L_SLOTS == A9CLUT_LIBRARY_SLOTS, "AP/CP library slots");
    a9clut_library_source library={slot,compiled->revision,{0}};
    cache_copy(library.uuid,compiled->uuid,sizeof(library.uuid));
    int32_t irc = upload_in_session(compiled, &eff_st, 1u, &bank, &marker, &gen, session, &library);
    if (irc != A9CLUT_ST_OK) {
        if (irc == AP_REPLY_UNCERTAIN)
            __atomic_store_n(&g_a9clut_ap.cp_synced, 0u, __ATOMIC_RELEASE);
        clut_free(compiled);
        if (session != power_session() || irc == AP_REPLY_UNCERTAIN) return P4L_UNCERTAIN;
        return (irc == A9CLUT_ST_BUSY) ? P4L_BUSY : P4L_IO;
    }

    /* Extract effective 8 native adjustments */
    int16_t defs[8];
    for (uint32_t i = 0; i < 8u; i++) {
        uint32_t off = A9CLUT_P3_PHOTO_OFF + A9CLUT_BR_DEFAULTS_OFF + i * 2u;
        defs[i] = (int16_t)((uint16_t)compiled->envelope[off] | ((uint16_t)compiled->envelope[off + 1u] << 8));
    }
    int16_t eff_adj[8];
    a9clut_still_adj(defs, &eff_st, eff_adj);
    clut_free(compiled);

    /* The CP already confirmed this activation. Track it even when updating
     * the saved index or preview pin subsequently fails. */
    ap_lock();
    if (session != power_session()) {
        ap_unlock();
        return P4L_UNCERTAIN;
    }
    g_a9clut_ap.active_session = session;
    g_a9clut_ap.active_generation = gen;
    g_a9clut_ap.active_marker   = marker;
    g_a9clut_ap.active_slot     = library.slot;
    g_a9clut_ap.active_revision = library.revision;
    cache_copy(g_a9clut_ap.active_uuid,library.uuid,sizeof(library.uuid));
    g_a9clut_ap.active_settings = eff_st;
    cache_copy(g_a9clut_ap.active_adj, eff_adj, (uint32_t)sizeof(eff_adj));
    /* COMMIT acknowledged the envelope CRC and requested strength; SELECT
     * checked the same resident digest and strength before acknowledging. */
    cache_copy(g_a9clut_ap.active_content_sha256, resident[bank].content_sha256,
               sizeof(g_a9clut_ap.active_content_sha256));
    g_a9clut_ap.active_strength = resident[bank].strength;
    frame_hidden = 0u;
    __atomic_store_n(&g_a9clut_ap.cp_synced, 1u, __ATOMIC_RELEASE);
    ap_unlock();
    if (is_commit) return p6_library_commit(g_a9clut_ap.lib_ctx, slot, &snap->slot[slot].id, &eff_st);
    return p4_library_set_preview(g_a9clut_ap.lib_ctx, &snap->slot[slot].id);
#endif
}

uint32_t a9clut_worker_submit(uint32_t kind, uint32_t slot, uint32_t cand_or_mask,
                              uint32_t card_idx, const p6_settings *st) {
#ifdef A9CLUT_NATIVE_SCALARS
    if (kind == A9CLUT_REQ_PREVIEW || kind == A9CLUT_REQ_REVERT || kind == A9CLUT_REQ_QUIESCE) return 0;
#endif
    if (kind < A9CLUT_REQ_PREVIEW || kind > A9CLUT_REQ_IMPORT_EMPTY) return 0;
    uint32_t session = power_session();
    uint64_t now = now_seconds();
    ap_lock();
    /* Only a pending preview may be replaced. Do not queue storage behind
     * an operation whose native I/O may never return, or queue edits during storage. */
    /* Preview has no UI waiter. A lost callback must not strand later work. */
    if (owner && !executing && now && now >= queued_at && now - queued_at >= 15u) {
        record_result(&g_a9clut_ap.pending_req, P4L_CANCELED);
        g_a9clut_ap.req_pending = 0; release_job();
    }
    if (kind == A9CLUT_REQ_METADATA && owner) {
        /* Reopening during an in-flight read can follow the same ticket.
         * Never replace a preview or attach a read to an imaging job. */
        uint32_t ticket = !detached && session == g_a9clut_ap.pending_req.session &&
            g_a9clut_ap.pending_req.kind == kind ? g_a9clut_ap.pending_req.gen : 0;
        ap_unlock(); return ticket;
    }
    if (kind == A9CLUT_REQ_REVERT && now && !detached && g_a9clut_ap.req_pending &&
        g_a9clut_ap.pending_req.session == session && session == power_session() &&
        (g_a9clut_ap.pending_req.kind == A9CLUT_REQ_COMMIT || g_a9clut_ap.pending_req.kind == A9CLUT_REQ_OFF)) {
        /* The queued save still owns its ticket, deadline and result. */
        uint32_t save = g_a9clut_ap.pending_req.gen;
        revert_if_save_fails = save;
        ap_unlock(); return save;
    }
    if (!now || session != power_session() || detached ||
        (executing && (g_a9clut_ap.pending_req.kind == A9CLUT_REQ_METADATA ||
                       is_storage(kind) || is_storage(g_a9clut_ap.pending_req.kind))) ||
        (g_a9clut_ap.req_pending && g_a9clut_ap.pending_req.kind != A9CLUT_REQ_PREVIEW)) {
        ap_unlock(); return 0;
    }
    uint32_t gen = ++g_a9clut_ap.req_gen_counter;
    if (!gen) gen = ++g_a9clut_ap.req_gen_counter;
    uint32_t must_schedule = !owner;
    if (must_schedule) owner = gen;
    if (must_schedule || executing || is_storage(kind)) queued_at = now;
    g_a9clut_ap.pending_req.session       = session;
    g_a9clut_ap.pending_req.kind          = kind;
    g_a9clut_ap.pending_req.gen           = gen;
    g_a9clut_ap.pending_req.slot          = slot;
    g_a9clut_ap.pending_req.candidate_idx = cand_or_mask;
    g_a9clut_ap.pending_req.delete_mask   = cand_or_mask;
    g_a9clut_ap.pending_req.card_index    = card_idx;
    g_a9clut_ap.pending_req.use_saved_settings = !st;
    if (st) g_a9clut_ap.pending_req.settings = *st;
    else    p6_settings_reset(&g_a9clut_ap.pending_req.settings);
    g_a9clut_ap.req_pending = g_a9clut_ap.worker_queued = 1u;
    g_a9clut_ap.worker_state = A9CLUT_WST_RUNNING;
    ap_unlock();
    if (must_schedule) schedule(gen);
    return gen;
}

/* Runtime selection and saved selection change at different points. Only
 * publish OFF locally after the peer confirms, even if a later disk write fails. */
static int32_t stop_runtime(uint32_t session) {
#ifdef A9CLUT_NATIVE_SCALARS
    return session == power_session() ? P4L_OK : P4L_CANCELED;
#else
    if (off_in_session(session) != A9CLUT_ST_OK) {
        __atomic_store_n(&g_a9clut_ap.cp_synced, 0u, __ATOMIC_RELEASE);
        return P4L_UNCERTAIN;
    }
    ap_lock();
    if (session != power_session()) { ap_unlock(); return P4L_UNCERTAIN; }
    g_a9clut_ap.active_marker = 0u;
    g_a9clut_ap.active_slot = P4L_OFF_SLOT;
    g_a9clut_ap.active_generation = 0;
    ap_zero(g_a9clut_ap.active_content_sha256, sizeof(g_a9clut_ap.active_content_sha256));
    g_a9clut_ap.active_strength = 0;
    frame_hidden = 0u;
    ap_unlock();
    return P4L_OK;
#endif
}

/* A running write retains ownership if the UI times out. No retry or
 * second worker may race it. The actual result is available on completion. */
int32_t a9clut_library_poll(uint32_t ticket, int32_t *result) {
    uint64_t now = now_seconds();
    ap_lock();
    if (!ticket) *result = P4L_BUSY;
    else if (executing && ticket == running_ticket) {
        if (!detached && now && (now < started_at || now - started_at < 120u)) { ap_unlock(); return 1; }
        detached = 1; *result = P4L_UNCERTAIN;
        if (g_a9clut_ap.req_pending) {
            record_result(&g_a9clut_ap.pending_req, P4L_CANCELED); g_a9clut_ap.req_pending = 0;
        }
    } else if (g_a9clut_ap.req_pending && ticket == g_a9clut_ap.pending_req.gen) {
        if (now && (now < queued_at || now - queued_at < 15u)) { ap_unlock(); return 1; }
        *result = P4L_CANCELED; record_result(&g_a9clut_ap.pending_req, *result);
        g_a9clut_ap.req_pending = 0; if (!executing) release_job();
    } else if (ticket == storage_ticket) *result = storage_result;
    else if (ticket == metadata_ticket) *result = metadata_result;
    else if (ticket == completed_ticket) *result = completed_result;
    else *result = P4L_CANCELED;
    ap_unlock(); return 0;
}
static int32_t run_request(a9clut_worker_req req) {
    int metadata_only = req.kind == A9CLUT_REQ_METADATA;
    int32_t init_rc = backend_init(metadata_only);
    if (init_rc != P4L_OK) return init_rc;
    if (req.session != power_session()) return P4L_CANCELED;

    if (req.kind != A9CLUT_REQ_QUIESCE && g_a9clut_ap.lib_ctx &&
        __atomic_load_n(&g_a9clut_ap.lib_ctx->cancel, __ATOMIC_ACQUIRE)) {
        (void)p4_library_resume(g_a9clut_ap.lib_ctx);
    }

    int32_t rc = P4L_OK;
    p4l_context *ctx = g_a9clut_ap.lib_ctx;
    if (req.kind != A9CLUT_REQ_QUIESCE && (!ctx->ready || (!metadata_only && needs_housekeeping))) {
        rc = recover_library(ctx, metadata_only);
        if (rc != P4L_OK) return rc;
        if (req.session != power_session()) return P4L_CANCELED;
        rc = sync_meta_from(ctx);
        if (rc != P4L_OK) return rc;
    }
#ifdef A9CLUT_NATIVE_SCALARS
    if ((req.kind == A9CLUT_REQ_COMMIT || req.kind == A9CLUT_REQ_OFF) &&
        req.candidate_idx != ctx->current.generation) return P4L_CHANGED;
#endif
    switch (req.kind) {
    case A9CLUT_REQ_METADATA:
        /* First init/recovery already published the snapshot. No preview,
         * runtime restore, pin/selection write, SD scan or CP transport. */
        return __atomic_load_n(&g_a9clut_ap.metadata_valid, __ATOMIC_ACQUIRE) ?
            P4L_OK : sync_meta_from(ctx);
    case A9CLUT_REQ_REVERT: {
        uint32_t slot = ctx->current.committed_slot;
        if (slot == P4L_OFF_SLOT) {
            rc = stop_runtime(req.session);
        } else {
            rc = apply_slot(slot, &ctx->current.settings[slot], 0, req.session);
        }
        if (rc == P4L_OK) rc = p4_library_set_preview(ctx, NULL);
        break;
    }
    case A9CLUT_REQ_PREVIEW: {
        /* Coalesce: if a newer request already arrived, skip obsolete preview */
        if (req.gen != __atomic_load_n(&g_a9clut_ap.req_gen_counter, __ATOMIC_ACQUIRE)) {
            rc = P4L_NOOP;
            break;
        }
        if (req.slot == P4L_OFF_SLOT) {
            rc = stop_runtime(req.session);
            if (rc == P4L_OK) rc = p4_library_set_preview(g_a9clut_ap.lib_ctx, NULL);
        } else {
            rc = apply_slot(req.slot, req.use_saved_settings ? NULL : &req.settings, 0, req.session);
        }
        break;
    }

    case A9CLUT_REQ_COMMIT: {
        if (req.slot == P4L_OFF_SLOT) {
            rc = stop_runtime(req.session);
            if (rc == P4L_OK) rc = p6_library_commit(g_a9clut_ap.lib_ctx, P4L_OFF_SLOT, NULL, NULL);
        } else {
            rc = apply_slot(req.slot, req.use_saved_settings ? NULL : &req.settings, 1, req.session);
        }
        sync_meta_from(g_a9clut_ap.lib_ctx);
        break;
    }

    case A9CLUT_REQ_OFF: {
        rc = stop_runtime(req.session);
        if (rc == P4L_OK) rc = p6_library_commit(g_a9clut_ap.lib_ctx, P4L_OFF_SLOT, NULL, NULL);
        sync_meta_from(g_a9clut_ap.lib_ctx);
        break;
    }

    case A9CLUT_REQ_SCAN:
        rc = p4_library_scan(g_a9clut_ap.lib_ctx);
        break;

    case A9CLUT_REQ_IMPORT:
    case A9CLUT_REQ_IMPORT_EMPTY:
        rc = a9clut_import_request(ctx, &req);
        sync_meta_from(g_a9clut_ap.lib_ctx);
        break;

    case A9CLUT_REQ_DELETE: {
        if (req.delete_mask & ~((1u << P4L_SLOTS) - 1u)) { rc = P4L_ARGUMENT; break; }
        uint32_t active = g_a9clut_ap.active_slot;
        if (active < P4L_SLOTS && (req.delete_mask & (1u << active))) rc = stop_runtime(req.session);
        if (rc == P4L_OK) rc = p6_library_delete_inactive(g_a9clut_ap.lib_ctx, req.delete_mask);
        sync_meta_from(g_a9clut_ap.lib_ctx);
        break;
    }

    case A9CLUT_REQ_QUIESCE:
        a9clut_hook_power_quiesce();
#ifndef A9CLUT_NATIVE_SCALARS
        invalidate_cp_cache();
#endif
        rc = P4L_OK;
        break;

    default:
        rc = P4L_ARGUMENT;
        break;
    }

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
