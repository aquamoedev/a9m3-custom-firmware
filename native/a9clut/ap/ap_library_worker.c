/* AP library-only profile. No CP transport, power hooks or active color state. */
#include "ap_clut.h"
#include "ap_worker_clock.h"
extern void *memset(void *, int, size_t);

static a9clut_ap_state ap;
static uint32_t next_ticket, owner, running, initializing;
static uint64_t queued_at;
static uint32_t ui_detached;
static uint32_t needs_housekeeping, metadata_done;
static int32_t metadata_result;

/* State transitions are short; never hold this lock over storage or Sony calls. */
static void lock(void) { while (__atomic_exchange_n(&ap.lock, 1u, __ATOMIC_ACQUIRE)) {} }
static void unlock(void) { __atomic_store_n(&ap.lock, 0u, __ATOMIC_RELEASE); }


a9clut_ap_state *a9clut_ap_get_state(void) { return &ap; }

static int32_t recover(p4l_context *ctx, int metadata_only) {
    int32_t rc = metadata_only ? a9clut_ap_recover_metadata(ctx) : p4_library_recover(ctx);
    if (rc == P4L_OK) needs_housekeeping = metadata_only;
    return rc;
}

static int32_t backend_init(int metadata_only) {
    lock();
    if (ap.initialized) { unlock(); return P4L_OK; }
    if (initializing) { unlock(); return P4L_BUSY; }
    initializing = 1;
    unlock();
    p4l_context *ctx = clut_malloc(p4_library_context_bytes());
    p4l_ports ports;
    a9clut_ap_fill_ports(&ports, &ap.selected_card);
    int32_t rc = ctx ? p4_library_init(ctx, &ports) : P4L_IO;
    if (rc == P4L_OK) rc = recover(ctx, metadata_only);
    if (ctx && rc != P4L_OK) { clut_free(ctx); ctx = NULL; }
    lock();
    ap.lib_ctx = ctx;
    ap.active_slot = ap.cached_committed_slot = P4L_OFF_SLOT;
    __atomic_store_n(&ap.initialized, rc == P4L_OK, __ATOMIC_RELEASE);
    initializing = 0;
    unlock();
    return rc;
}

int32_t a9clut_ap_backend_init(void) { return backend_init(0); }

typedef struct { uintptr_t *vt; uint32_t base_pad[4]; uintptr_t table[7]; uint32_t ticket; } library_job;

static void end_locked(int32_t rc) {
    if (ap.pending_req.kind == A9CLUT_REQ_METADATA) {
        metadata_done = owner;
        metadata_result = rc;
    }
    ap.last_error = rc;
    ap.worker_state = rc == P4L_OK || rc == P4L_NOOP ? A9CLUT_WST_DONE : A9CLUT_WST_ERROR;
    owner = running = ui_detached = ap.req_pending = ap.worker_queued = 0;
}
static void drop_waiting(uint32_t ticket, int32_t rc) {
    lock();
    if (owner && owner == ticket && !running) end_locked(rc);
    unlock();
}
static void abandon(library_job *j) { drop_waiting(j->ticket, P4L_CANCELED); }
void a9clut_metadata_drop_ticket(uint32_t ticket) { drop_waiting(ticket, P4L_CANCELED); }
static void destroy(library_job *j) { abandon(j); clut_native_base_destroy(j); }
static void dispose(library_job *j) { destroy(j); clut_native_sized_delete(j, sizeof(*j)); }

static void execute(library_job *j) {
    uint64_t now = now_seconds();
    lock();
    if (owner != j->ticket || !owner || running) { unlock(); return; }
    /* The confirmation page might have left without another poll. Enforce
     * the same admission deadline here, before opening any saved originals. */
    if (!now || now < queued_at || now - queued_at >= 15u) {
        end_locked(P4L_CANCELED); unlock(); return;
    }
    running = 1; ap.req_pending = 0;
    const a9clut_worker_req req = ap.pending_req;
    ap.selected_card = req.card_index;
    unlock();
    int metadata_only = req.kind == A9CLUT_REQ_METADATA;
    int32_t opened = backend_init(metadata_only);
    if (opened != P4L_OK) { lock(); end_locked(opened); unlock(); return; }
    p4l_context *ctx = ap.lib_ctx;
    if (!ctx->ready || (!metadata_only && needs_housekeeping)) {
        int32_t recovered = recover(ctx, metadata_only);
        if (recovered != P4L_OK) { lock(); end_locked(recovered); unlock(); return; }
    }
    int32_t rc = metadata_only ? P4L_OK : P4L_ARGUMENT;
    if (req.kind == A9CLUT_REQ_SCAN) rc = p4_library_scan(ctx);
    if (req.kind == A9CLUT_REQ_IMPORT || req.kind == A9CLUT_REQ_IMPORT_EMPTY)
        rc = a9clut_import_request(ctx, &req);
    if (req.kind == A9CLUT_REQ_DELETE) {
        /* Only clear the saved selection when deleting that slot. This profile
           never enables an active runtime style. Check each index transaction. */
        uint32_t slot = ctx->current.committed_slot;
        rc = P4L_OK;
        if (slot < P4L_SLOTS && (req.delete_mask & (1u << slot)))
            rc = p6_library_commit(ctx, P4L_OFF_SLOT, NULL, NULL);
        if (rc == P4L_OK || rc == P4L_NOOP) rc = p4_library_set_preview(ctx, NULL);
        if (rc == P4L_OK || rc == P4L_NOOP) rc = p6_library_delete(ctx, req.delete_mask);
    }
    lock(); end_locked(rc); unlock();
}

uint32_t a9clut_worker_submit(uint32_t kind, uint32_t slot, uint32_t arg, uint32_t card, const p6_settings *unused) {
    (void)unused;
    if (kind != A9CLUT_REQ_SCAN && kind != A9CLUT_REQ_IMPORT && kind != A9CLUT_REQ_IMPORT_EMPTY &&
        kind != A9CLUT_REQ_DELETE && kind != A9CLUT_REQ_METADATA) return 0;
    uint64_t now = now_seconds();
    lock();
    if (owner || initializing) {
        uint32_t follow = owner && !ui_detached && kind == A9CLUT_REQ_METADATA &&
            ap.pending_req.kind == kind ? owner : 0;
        unlock(); return follow;
    }
    if (!++next_ticket) ++next_ticket;
    uint32_t ticket = next_ticket;
    owner = ticket; queued_at = now; ui_detached = 0;
    ap.req_pending = ap.worker_queued = 1; ap.worker_state = A9CLUT_WST_RUNNING;
    ap.pending_req = (a9clut_worker_req){ .kind = kind, .gen = ticket, .slot = slot,
        .candidate_idx = arg, .delete_mask = arg, .card_index = card };
    unlock();
    void *mgr = clut_native_manager_get();
    library_job *j = mgr ? clut_malloc(sizeof(*j)) : NULL;
    if (!j || !now) { if (j) clut_free(j); drop_waiting(ticket, P4L_IO); return ticket; }
    memset(j, 0, sizeof(*j)); clut_native_base_construct(j);
    j->ticket = ticket;
    j->table[1] = a9clut_get_aslr_base() + 0x0544fbb8u;
    j->table[2] = (uintptr_t)destroy; j->table[3] = (uintptr_t)dispose;
    j->table[4] = (uintptr_t)execute; j->table[5] = j->table[6] = (uintptr_t)abandon;
    j->vt = &j->table[2];
    clut_native_register(mgr, j, 0x1a6u, 0, 1);
    return ticket;
}

/* Queued timeout invalidates the ticket. An in-flight write is never
   canceled mid-transaction; report uncertainty and exclude overlapping work. */
int32_t a9clut_library_poll(uint32_t ticket, int32_t *result) {
    uint64_t now = now_seconds();
    lock();
    if (ticket && ticket == metadata_done && ticket != owner) *result = metadata_result;
    else if (!ticket || ticket != next_ticket) *result = P4L_BUSY;
    else if (owner && (!now || now - queued_at >= (running ? 120u : 15u))) {
        if (running) { ui_detached = 1; *result = P4L_UNCERTAIN; }
        else { end_locked(P4L_CANCELED); *result = P4L_CANCELED; }
    } else if (owner && !ui_detached) { unlock(); return 1; }
    else *result = owner ? P4L_UNCERTAIN : ap.last_error;
    unlock(); return 0;
}

int32_t a9clut_ap_get_snapshot(p4l_snapshot *out) {
    return ap.initialized ? p4_library_snapshot(ap.lib_ctx, out) : P4L_IO;
}
int32_t a9clut_ap_get_candidates(uint32_t first, uint32_t count, p4l_candidate *out, uint32_t *total) {
    return ap.initialized ? p4_library_candidates(ap.lib_ctx, first, count, out, total) : P4L_IO;
}
