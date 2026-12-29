#include "ap_clut.h"
#include "ap_worker_clock.h"
#include "p6_blend.h"
#include "cache_common.h"
#include "photo_look_packet.h"
#include "live_style_tag.h"

/* ============================================================================
 * Sony A9M3 (4.00) AP <-> CP RPC Transport & Generation-Coalesced Owner Worker
 * Transport: factory no-reply send, independently observed private 32-byte ACK.
 * ============================================================================ */

static a9clut_ap_state g_a9clut_ap;
enum { AP_REPLY_UNCERTAIN = -900, AP_PEER_INCOMPATIBLE = -901, AP_MAILBOX_BUSY = -902,
       AP_PREVIEW_REPLACED = -903, AP_SELECT_NO_ACK = -904, AP_TABLE_MISS = -905 };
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

enum { NATIVE_VALUES = 1, NATIVE_STAGED = 2, NATIVE_PARTIAL = 4 };
static struct {
    uint32_t version, slot; /* slot is used only by the owner worker */
    uint64_t info, words[2];
} native_preview;

/* 0x24E62CC takes the dispatch envelope: word at +4 and payload at +0x10.
 * Its 0xD1 constructor samples the current settings and queues its own job. */
extern void clut_native_queue_refresh(const void *envelope);
static void queue_native_refresh(void) {
    const uint32_t envelope[6] = {0, 1};
    clut_native_queue_refresh(envelope);
}

/* Serialized by the owner worker. Use atomics for the payload too so that a
 * concurrent reader can reject a torn publication without a lock or retry. */
static void publish_native(uint32_t session, unsigned flags, uint32_t slot,
                           const int16_t *values) {
    native_preview.slot = slot;
    uint64_t words[2] = {0};
    if (values) {
        cache_copy(words, values, sizeof(words));
        flags |= NATIVE_VALUES;
    }
    __atomic_add_fetch(&native_preview.version, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&native_preview.words[0], words[0], __ATOMIC_SEQ_CST);
    __atomic_store_n(&native_preview.words[1], words[1], __ATOMIC_SEQ_CST);
    __atomic_store_n(&native_preview.info, ((uint64_t)session << 32) | flags, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&native_preview.version, 1u, __ATOMIC_SEQ_CST);
}

__attribute__((retain)) int a9clut_ap_read_native_preview(int16_t out[8]) {
    uint32_t version = __atomic_load_n(&native_preview.version, __ATOMIC_SEQ_CST);
    if (!out || (version & 1u)) return 0;
    uint64_t info = __atomic_load_n(&native_preview.info, __ATOMIC_SEQ_CST);
    if (!(info & NATIVE_VALUES) || (uint32_t)(info >> 32) != power_session()) return 0;
    uint64_t words[2] = {
        __atomic_load_n(&native_preview.words[0], __ATOMIC_SEQ_CST),
        __atomic_load_n(&native_preview.words[1], __ATOMIC_SEQ_CST)
    };
    if (version != __atomic_load_n(&native_preview.version, __ATOMIC_SEQ_CST) ||
        (uint32_t)(info >> 32) != power_session()) return 0;
    cache_copy(out, words, sizeof(words));
    return 1;
}

__attribute__((retain)) int a9clut_ap_native_preview_staged(void) {
    uint64_t info = __atomic_load_n(&native_preview.info, __ATOMIC_ACQUIRE);
    return (info & NATIVE_STAGED) && (uint32_t)(info >> 32) == power_session();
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
static uint32_t frame_hidden, active_serial;
/* Take a consistent copy without waiting or performing I/O. The
 * ordinary still-mode entry may consume it; it is not a per-exposure callback. */
static int selection_ready_locked(void) {
    uint64_t native = __atomic_load_n(&native_preview.info, __ATOMIC_ACQUIRE);
    int native_only = (native & NATIVE_PARTIAL) && (uint32_t)(native >> 32) == power_session();
    return !native_only && !frame_hidden &&
        __atomic_load_n(&g_a9clut_ap.cp_synced, __ATOMIC_ACQUIRE) &&
        g_a9clut_ap.active_session == __atomic_load_n(&g_a9clut_ap.cp_session, __ATOMIC_ACQUIRE) &&
        a9clut_is_custom_marker(g_a9clut_ap.active_marker) && g_a9clut_ap.active_generation;
}
uint32_t a9clut_ap_live_serial(uint32_t *session) {
    uint32_t expected=0;
    if (!session || !__atomic_compare_exchange_n(&g_a9clut_ap.lock,&expected,1u,0,
            __ATOMIC_ACQUIRE,__ATOMIC_RELAXED)) return 0;
    uint32_t s=selection_ready_locked() ? active_serial : 0;
    if (s) *session=g_a9clut_ap.active_session;
    ap_unlock();
    return s;
}
int a9clut_ap_frame_selection(a9clut_frame_look *out, a9clut_library_source *library) {
    uint32_t expected = 0;
    if (!out || !__atomic_compare_exchange_n(&g_a9clut_ap.lock, &expected, 1u, 0,
            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0;
    int ready=selection_ready_locked();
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
#ifdef A9OG_MOVIE_FRAMEWORK
#include "og_proto.h"
typedef struct {
    uint32_t state, seq;
    uint8_t  op;
    a9og_rpc_reply reply;
} a9og_mailbox;
static a9og_mailbox og_reply_box;

static inline int og_mb_move(a9og_mailbox *m, uint32_t from, uint32_t to) {
    return __atomic_compare_exchange_n(&m->state, &from, to, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}
static inline int og_mb_begin(a9og_mailbox *m, uint32_t seq, uint8_t op) {
    if (!seq || !og_mb_move(m, MB_EMPTY, MB_SETUP)) return 0;
    m->seq = seq;
    m->op  = op;
    __atomic_store_n(&m->state, MB_WAIT, __ATOMIC_RELEASE);
    return 1;
}
static inline int og_mb_deliver(a9og_mailbox *m, const a9og_rpc_reply *p) {
    if (!p || p->msg_type != 1u || p->api_id != A9OG_IPC_API_ID || p->magic != A9OG_RPC_MAGIC) return 0;
    if (!og_mb_move(m, MB_WAIT, MB_COPY)) return 1;
    int match = (p->seq == m->seq && p->op == m->op);
    if (match) m->reply = *p;
    if (!og_mb_move(m, MB_COPY, match ? MB_READY : MB_WAIT))
        __atomic_store_n(&m->state, MB_EMPTY, __ATOMIC_RELEASE);
    return 1;
}
static inline int og_mb_take(a9og_mailbox *m, a9og_rpc_reply *out) {
    if (__atomic_load_n(&m->state, __ATOMIC_ACQUIRE) != MB_READY) return 0;
    *out = m->reply;
    __atomic_store_n(&m->state, MB_EMPTY, __ATOMIC_RELEASE);
    return 1;
}
static inline void og_mb_expire(a9og_mailbox *m) {
    for (;;) {
        uint32_t s = __atomic_load_n(&m->state, __ATOMIC_ACQUIRE);
        if (s != MB_WAIT && s != MB_READY && s != MB_COPY) return;
        if (og_mb_move(m, s, s == MB_COPY ? MB_ABANDONED : MB_EMPTY)) return;
    }
}
#endif
static a9clut_mailbox private_reply, record_reply;
static a9clut_mailbox *mailbox_for(uint8_t op) {
    return op == A9CLUT_OP_RECORD_GET || op == A9CLUT_OP_RECORD_PUT ? &record_reply : &private_reply;
}
extern int32_t clut_recv_imaging(uint32_t, void **, uint32_t);
extern uint32_t clut_received_size(const void *);
extern uint32_t clut_received_source(const void *);
static uint64_t rpc_millis(void);
__attribute__((retain)) int32_t a9clut_recv_imaging(uint32_t queue, void **out, uint32_t timeout) {
    int32_t rc=clut_recv_imaging(queue,out,timeout);
    if (!rc && queue==0x80020002u && out && *out &&
        clut_received_source(*out)==A9CLUT_IPC_MQ_ID) {
        uint32_t sz = clut_received_size(*out);
#ifdef A9OG_MOVIE_FRAMEWORK
        if (sz == sizeof(a9og_rpc_reply) &&
            __atomic_load_n(&og_reply_box.state, __ATOMIC_ACQUIRE) == MB_WAIT) {
            if (og_mb_deliver(&og_reply_box, (const a9og_rpc_reply *)(*out))) {
                return rc;
            }
        }
#endif
        if (sz == sizeof(a9clut_rpc_reply) &&
            (__atomic_load_n(&private_reply.state,__ATOMIC_ACQUIRE)==MB_WAIT ||
             __atomic_load_n(&record_reply.state,__ATOMIC_ACQUIRE)==MB_WAIT)) {
            const a9clut_rpc_reply *p=*out;
            uint64_t received=(p->op==A9CLUT_OP_BUILD_ID && p->api_id==A9CLUT_IPC_API_ID &&
                               p->magic==A9CLUT_RPC_MAGIC && p->msg_type==1) ? rpc_millis() : 0;
            (void)mb_deliver(mailbox_for(p->op),p,sizeof(*p),received);
        }
    }
    return rc;  /* original receiver retains ownership, including of private replies */
}

#ifdef A9OG_MOVIE_FRAMEWORK
__attribute__((retain)) int32_t a9og_ap_rpc_send_sync(const a9og_rpc_req *req, a9og_rpc_reply *rep) {
    if (!req || !rep) return A9OG_ST_BAD_ARG;
    ap_zero(rep, sizeof(*rep));
    uint32_t session = power_session();
    uint64_t start = rpc_millis();
    if (!start) return A9OG_ST_NOT_READY;
    if (!og_mb_begin(&og_reply_box, req->seq, req->op)) return A9OG_ST_BUSY;
    clut_exec_infra_cmd(A9OG_IPC_MQ_ID, req, sizeof(*req), 0u, NULL, 0u);
    for (unsigned i = 0u; i <= 100u; ++i) {
        uint64_t now = rpc_millis();
        if (session != power_session() || now < start) break;
        if (og_mb_take(&og_reply_box, rep)) {
            return (session == power_session()) ? rep->status : A9OG_ST_NOT_READY;
        }
        if (now - start >= 500u) break;
        if (i != 100u) (void)clut_usleep(5000u);
    }
    og_mb_expire(&og_reply_box);
    return A9OG_ST_NOT_READY;
}
#endif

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
    if (!start) return AP_REPLY_UNCERTAIN;
    a9clut_mailbox *mailbox = mailbox_for(hdr->op);
    if (!mb_begin(mailbox,hdr->seq,hdr->op)) return AP_MAILBOX_BUSY;
    clut_exec_infra_cmd(A9CLUT_IPC_MQ_ID, req, req_len, 0, NULL, 0);
    for (unsigned i=0;i<=200;i++) {
        uint64_t now=rpc_millis();
        if (session!=power_session() || now<start) break;
        int expired = now-start>=1000u;
        if (expired && hdr->op!=A9CLUT_OP_BUILD_ID) break;
        uint64_t received=0;
        if (mb_take(mailbox,rep,&received)) {
            if (expired && (received<start || received-start>=1000u)) {
                /* A late (or undated) frame is not a valid probe observation. */
                ap_zero(rep,sizeof(*rep));
                return AP_REPLY_UNCERTAIN;
            }
            return session==power_session() ? rep->status : A9CLUT_ST_NOT_READY;
        }
        if (expired) break; /* never wait longer for an unreceived ID */
        if (i!=200) (void)clut_usleep(5000u);
    }
    mb_expire(mailbox);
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
    if (rc == AP_MAILBOX_BUSY || (req->op != A9CLUT_OP_OFF &&
        (rc == A9CLUT_ST_BAD_ARG || rc == A9CLUT_ST_BUSY || rc == A9CLUT_ST_NOT_READY ||
         rc == A9CLUT_ST_STATE || rc == A9CLUT_ST_FORMAT || rc == A9CLUT_ST_CRC ||
         rc == A9CLUT_ST_NO_MEM))) {
        ap_lock();
        if (session == power_session()) frame_hidden = was_hidden;
        ap_unlock();
    }
    return rc;
}

/* ---------- Synchronous RPC Primitives ---------- */

static int32_t request_build_id(uint32_t session, uint8_t out[16], unsigned *reason) {
    a9clut_rpc_req_hdr req = {0};
    a9clut_rpc_reply rep = {0};
    if (reason) *reason = A9CP_ID_UNAVAILABLE;
    req.msg_type = 5;
    req.op = A9CLUT_OP_BUILD_ID;
    req.api_id = A9CLUT_IPC_API_ID;
    req.magic = A9CLUT_RPC_MAGIC;
    req.seq = next_seq();
    int32_t rc = rpc_call(&req, sizeof(req), &rep, session);
    if (rc != A9CLUT_ST_OK) {
        /* Only mb_take populates this local copy. Never interpret a local
         * session/clock error as a negative response from the camera peer. */
        if (reason && rep.magic == A9CLUT_RPC_MAGIC && session == power_session())
            *reason = rep.status == A9CLUT_ST_NOT_READY ? A9CP_ID_NOT_READY : A9CP_ID_REJECTED;
        return rc;
    }
    const uint8_t *bytes = (const uint8_t *)&rep + offsetof(a9clut_rpc_reply, bank);
    uint8_t nonzero = 0;
    for (unsigned i = 0; i < 16; i++) nonzero |= bytes[i];
    if (!nonzero) {
        if (reason) *reason = A9CP_ID_EMPTY;
        return AP_REPLY_UNCERTAIN;
    }
    cache_copy(out, bytes, 16);
    return A9CLUT_ST_OK;
}

/* The combined packager stamps its paired CP's build ID here. */
__attribute__((retain, section(".rodata.ap_expected_cp_id"), aligned(4)))
const volatile uint8_t a9clut_expected_cp_id[16] = {0};

__attribute__((retain)) int32_t a9clut_ap_read_cp_build_id(uint8_t out[16]) {
    if (!out) return A9CLUT_ST_BAD_ARG;
    int32_t rc = request_build_id(power_session(), out, NULL);
    return rc == AP_MAILBOX_BUSY ? A9CLUT_ST_BUSY : rc;
}

#ifdef A9CLUT_PILOT_RECORD
#include "../../../sdk/pilot.h"
_Static_assert(PILOT_CP_RECORD_BYTES == A9CLUT_RECORD_BYTES, "record wire size");

/* The transport returns only 12 record bytes plus the version per reply.
 * Do not expose a partial snapshot to the caller. */
static PilotStatus record_snapshot(uint32_t session, uint8_t *dst, uint32_t n,
                                   uint32_t start, uint32_t *version) {
    for (uint32_t off = 0; off < n; off += 12) {
        a9clut_rpc_req_hdr req = {.msg_type=5, .op=A9CLUT_OP_RECORD_GET,
            .api_id=A9CLUT_IPC_API_ID, .magic=A9CLUT_RPC_MAGIC, .seq=next_seq(), .arg0=start + off};
        a9clut_rpc_reply rep;
        if (rpc_call(&req, sizeof(req), &rep, session)) return PILOT_STATUS_IO;
        if (off && *version != rep.bank) return PILOT_STATUS_CONFLICT;
        *version = rep.bank;
        cache_copy(dst + off, (uint8_t *)&rep + offsetof(a9clut_rpc_reply, style_marker),
                   n - off < 12 ? n - off : 12);
    }
    return PILOT_STATUS_OK;
}

/* Private entry linked only to the matching Pilot build. Called by a worker
 * thread in this process. No pointers or bus addresses travel over RPC. */
__attribute__((retain)) PilotStatus a9clut_pilot_record(void *out, const void *old,
                                                       const void *next, size_t n, uint32_t offset) {
    static uint32_t busy;
    static a9clut_rpc_write_req put;
    static uint8_t snapshot[PILOT_CP_RECORD_BYTES];
    if (!n || (!!out == !!next) || (old && out)) return PILOT_STATUS_INVALID_ARGUMENT;
    if (offset >= sizeof snapshot || n > sizeof snapshot - offset) return PILOT_STATUS_RANGE;
    if (__atomic_exchange_n(&busy, 1u, __ATOMIC_ACQUIRE)) return PILOT_STATUS_SYSTEM;
    uint32_t session = power_session(), version = 0;
    uint8_t id[16];
    PilotStatus rc = PILOT_STATUS_DISABLED;
    if (request_build_id(session, id, NULL)) goto done;
    for (unsigned i=0; i<16; ++i) if (id[i] != a9clut_expected_cp_id[i]) goto done;
    rc = record_snapshot(session, snapshot, n, offset, &version);
    if (rc) goto done;
    if (out) { cache_copy(out, snapshot, n); goto done; }
    if (old && !cache_equal(old, snapshot, n)) { rc = PILOT_STATUS_CONFLICT; goto done; }
    if (cache_equal(next, snapshot, n)) goto done;
    if (version == UINT32_MAX) { rc = PILOT_STATUS_DISABLED; goto done; }
    uint32_t crc = ~cache_crc_update(~0u, next, n);
    uint32_t slice = ((uint32_t)n << 16) | offset;
    /* A lost final reply may follow a commit. Never replay a PUT automatically. */
    rc = PILOT_STATUS_IO;
    for (uint32_t pos = 0; pos < n;) {
        uint32_t chunk = n - pos;
        if (chunk > sizeof put.data) chunk = sizeof put.data;
        cache_copy(put.data, (const uint8_t *)next + pos, chunk);
        put.hdr = (a9clut_rpc_req_hdr){.msg_type=5, .op=A9CLUT_OP_RECORD_PUT,
            .api_id=A9CLUT_IPC_API_ID, .magic=A9CLUT_RPC_MAGIC, .seq=next_seq(),
            .arg0=version, .arg1=chunk, .arg2=crc, .arg3=slice, .reserved=pos};
        a9clut_rpc_reply ack;
        int32_t status = rpc_call(&put, sizeof(put.hdr) + chunk, &ack, session);
        if (status == A9CLUT_ST_STALE) { rc = PILOT_STATUS_CONFLICT; goto done; }
        pos += chunk;
        if (status || ack.bank != version + (pos == n) || ack.style_marker != crc ||
            ack.gen_lo != pos || ack.gen_hi != slice) goto done;
    }
    uint32_t observed = 0;
    if (!record_snapshot(session, snapshot, n, offset, &observed) && observed == version + 1u &&
        cache_equal(snapshot, next, n)) rc = PILOT_STATUS_OK;
 done:
    __atomic_store_n(&busy, 0u, __ATOMIC_RELEASE);
    return rc;
}

#endif

/* Only the serialized owner probes and uses this cache. A fresh diagnostic
 * read uses the transport independently and never changes this decision. */
static struct {
    uint32_t session;
    unsigned probed, compatible, select_retry_used;
    uint64_t retry_after_ms;
} cp_peer;

static struct { uint32_t session, status; uint8_t id[16]; } observed_peer;

unsigned a9clut_ap_cached_cp_id(uint8_t out[16]) {
    uint32_t expected=0;
    if (!out || !__atomic_compare_exchange_n(&g_a9clut_ap.lock,&expected,1u,0,
            __ATOMIC_ACQUIRE,__ATOMIC_RELAXED)) return A9CP_ID_UNKNOWN;
    unsigned status=observed_peer.session==power_session() ? observed_peer.status : A9CP_ID_UNKNOWN;
    if (status==A9CP_ID_MATCH || status==A9CP_ID_OTHER)
        cache_copy(out,observed_peer.id,sizeof(observed_peer.id));
    ap_unlock();
    return status;
}

static int peer_can_apply(uint32_t session, int user_selection) {
    if (session != power_session()) return 0;
    if (cp_peer.session != session) {
        cp_peer.session = session;
        cp_peer.probed = cp_peer.compatible = cp_peer.select_retry_used = 0;
        cp_peer.retry_after_ms = 0;
    }
    if (!cp_peer.probed || (user_selection && cp_peer.retry_after_ms &&
                            rpc_millis() >= cp_peer.retry_after_ms)) {
        uint8_t id[16];
        unsigned reason;
        int32_t rc = request_build_id(session, id, &reason);
        /* A concurrent diagnostic may own the mailbox. No probe was sent. */
        if (rc == AP_MAILBOX_BUSY) return 0;
        /* One late identity check per session after an uncertain startup.
         * Never retry here in a loop, on capture or on automatic restore.
         * Explicit Off cannot use the uncertain-startup retry. */
        cp_peer.retry_after_ms = 0;
        if (!cp_peer.probed && (rc == A9CLUT_ST_NOT_READY || rc == AP_REPLY_UNCERTAIN)) {
            uint64_t now = rpc_millis();
            if (now) cp_peer.retry_after_ms = now + 5000u;
        }
        cp_peer.probed = 1;
        if (rc == A9CLUT_ST_OK) {
            unsigned mismatch = 0;
            for (unsigned i = 0; i < sizeof(id); i++)
                mismatch |= id[i] ^ a9clut_expected_cp_id[i];
            /* request_build_id already rejects an all-zero reply. */
            cp_peer.compatible = !mismatch;
        }
        ap_lock();
        observed_peer.session=session;
        observed_peer.status=reason;
        if (rc==A9CLUT_ST_OK) {
            cache_copy(observed_peer.id,id,sizeof(id));
            observed_peer.status=cp_peer.compatible ? A9CP_ID_MATCH : A9CP_ID_OTHER;
        }
        ap_unlock();
    }
    return session == power_session() && cp_peer.compatible;
}

/* Also stop automatic retries if an identified peer goes silent, sends an
 * unverifiable ACK, or clearly rejects the library activation opcode. */
static void mute_peer(uint32_t session, int cached_select_no_ack) {
    uint64_t now = cached_select_no_ack ? rpc_millis() : 0;
    ap_lock();
    if (session == power_session() && cp_peer.session == session) {
        /* A resident SELECT cannot leave an open upload. Allow one future
         * user choice to re-identify this peer and confirm its target bank. */
        cp_peer.retry_after_ms = 0;
        if (now && cp_peer.compatible && !cp_peer.select_retry_used) {
            cp_peer.select_retry_used = 1;
            cp_peer.retry_after_ms = now + 5000u;
        }
        cp_peer.compatible = 0;
        __atomic_store_n(&g_a9clut_ap.cp_synced, 0u, __ATOMIC_RELEASE);
    }
    ap_unlock();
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

/* Only successful library activations carry a serial above the marker byte. */
static int activation_marker_ok(uint32_t packed, uint32_t bank, int library, uint32_t seq) {
    uint32_t serial=packed>>8;
    if ((packed&255u)!=a9clut_bank_to_marker(bank)) return 0;
    if (!library) return !serial;
    if (!serial || serial<seq || serial>LIVE_SERIAL_MAX) return 0;
    /* If AP restarted while CP stayed up, keep the CP-issued high water
     * before emitting any live record; a subsequent CP restart can then
     * use the next AP request as its floor. Diagnostics may advance it. */
    uint32_t seen=__atomic_load_n(&g_a9clut_ap.rpc_seq,__ATOMIC_RELAXED);
    while (seen<serial && !__atomic_compare_exchange_n(&g_a9clut_ap.rpc_seq,&seen,serial,0,
           __ATOMIC_ACQ_REL,__ATOMIC_RELAXED)) {}
    return 1;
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
    if (library && rc == AP_REPLY_UNCERTAIN) return AP_SELECT_NO_ACK;
    if (rc == A9CLUT_ST_OK && (bank >= A9CLUT_MAX_BANKS || !gen || rep.bank != bank ||
        !activation_marker_ok(rep.style_marker,bank,library!=NULL,reqp->hdr.seq) || rep.gen_lo != (uint32_t)gen ||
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

static uint32_t find_cp_cache(const uint8_t sha[32], uint16_t strength, uint32_t session,
                              int allow_prior_hint) {
    uint32_t hint = A9CLUT_MAX_BANKS;
    for (uint32_t i = 0; i < A9CLUT_MAX_BANKS; i++) {
        if (resident[i].generation &&
            cache_equal(resident[i].content_sha256, sha, 32u) &&
            resident[i].strength == strength) {
            if (resident[i].session == session) return i;
            if (allow_prior_hint && hint == A9CLUT_MAX_BANKS) hint = i;
        }
    }
    return hint;
}

static int preview_superseded(uint32_t ticket);
static int upload_replaced(uint32_t ticket, uint32_t slot, const p6_settings *settings,
                           uint32_t session) {
    if (!ticket) return 0;
    ap_lock();
    const a9clut_worker_req *next = &g_a9clut_ap.pending_req;
    int replaced = ticket != g_a9clut_ap.req_gen_counter;
    /* Finishing this transfer also serves an immediately following OK on
     * the same row and settings. No other worker can mutate the library. */
    if (replaced && g_a9clut_ap.req_pending && next->session == session &&
        (next->kind == A9CLUT_REQ_COMMIT || next->kind == A9CLUT_REQ_PREVIEW) &&
        (!next->check_generation || next->candidate_idx == g_a9clut_ap.lib_ctx->current.generation) &&
        next->slot == slot && slot < P4L_SLOTS) {
        const p6_settings *s = next->use_saved_settings ?
            &g_a9clut_ap.lib_ctx->current.settings[slot] : &next->settings;
        replaced = !cache_equal(settings,s,sizeof(*s));
    }
    ap_unlock();
    return replaced;
}
static void abort_transfer(a9clut_rpc_reply *rep, uint32_t session) {
    a9clut_rpc_req_hdr req = {0};
    req.msg_type = 5u;
    req.op = A9CLUT_OP_ABORT;
    req.api_id = A9CLUT_IPC_API_ID;
    req.magic = A9CLUT_RPC_MAGIC;
    req.seq = next_seq();
    (void)rpc_call(&req,sizeof(req),rep,session);
}
static int32_t try_resident(const uint8_t sha[32], uint16_t strength, uint32_t *out_bank,
                                 uint32_t *out_marker, uint64_t *out_gen, uint32_t session,
                                 const a9clut_library_source *library, int explicit_choice) {
    /* Native slider values travel in frame snapshots; only content and strength
     * determine the immutable CP tables. Confirm their identity before applying a new edit. */
    /* A new explicit choice can ask an identified peer to revalidate its
     * old table. A hint is never a frame source. LIBRARY_SELECT checks the
     * generation, digest, strength, UUID and revision on the actual CP. */
    int hint_ok = explicit_choice && library && cp_peer.session == session && cp_peer.compatible;
    if (hint_ok || __atomic_load_n(&g_a9clut_ap.cp_synced, __ATOMIC_ACQUIRE) ||
        (library && cp_peer.session == session && cp_peer.compatible && cp_peer.select_retry_used)) {
        uint32_t bank = find_cp_cache(sha, strength, session, hint_ok);
        if (bank < A9CLUT_MAX_BANKS) {
            uint64_t gen = resident[bank].generation;
            uint32_t mk = 0;
            int32_t src = select_in_session(bank, gen, sha, strength, &mk, session, library);
            if (session != power_session()) return A9CLUT_ST_NOT_READY;
            if (src == A9CLUT_ST_OK) {
                resident[bank].session = session;
                if (out_bank)   *out_bank   = bank;
                if (out_marker) *out_marker = mk;
                if (out_gen)    *out_gen    = gen;
                return A9CLUT_ST_OK;
            }
            if (library && src == A9CLUT_ST_BAD_ARG) return AP_PEER_INCOMPATIBLE;
            if (src == AP_TABLE_MISS) return AP_REPLY_UNCERTAIN; /* local-only decision */
            if (src != A9CLUT_ST_STALE) return src;
            resident[bank].generation = 0;
            /* The peer contradicted our directory. Do not supply old camera
             * settings if the following replacement upload cannot complete. */
            __atomic_store_n(&g_a9clut_ap.cp_synced, 0u, __ATOMIC_RELEASE);
        }
    }

    return AP_TABLE_MISS;
}

static int32_t upload_in_session(const p4_json_result *res, const p6_settings *st,
                                 uint32_t activate, uint32_t *out_bank, uint32_t *out_marker,
                                 uint64_t *out_gen, uint32_t session,
                                 const a9clut_library_source *library, uint32_t preview_ticket, int *full) {
    if (!res || !st || res->envelope_bytes < A9CLUT_P3_BASE_BYTES ||
        res->envelope_bytes > A9CLUT_P3_FULL_BYTES) return A9CLUT_ST_BAD_ARG;
    /* 1. BEGIN (retry briefly if CP returns BUSY while a burst capture drains) */
    a9clut_rpc_req_hdr breq;
    a9clut_rpc_reply rep;
    int32_t rc = A9CLUT_ST_BUSY;
    for (uint32_t attempt = 0; attempt < 4u; attempt++) {
        if (preview_superseded(preview_ticket)) return AP_PREVIEW_REPLACED;
        ap_zero(&breq, sizeof(breq));
        breq.msg_type = 5u;
        breq.op       = A9CLUT_OP_BEGIN;
        breq.api_id   = A9CLUT_IPC_API_ID;
        breq.magic    = A9CLUT_RPC_MAGIC;
        breq.seq      = next_seq();
        breq.arg0     = res->envelope_bytes;
        rc = rpc_call(&breq, sizeof(breq), &rep, session);
        if (rc != A9CLUT_ST_BUSY) break;
        /* All 63 publications are pinned in this peer. Still send the first
         * BEGIN: an independent CP reset may already have freed the banks. */
        if (full && cp_peer.compatible && cp_peer.session == session) {
            unsigned i = 0;
            while (i < A9CLUT_MAX_BANKS && resident[i].generation && resident[i].session == session) ++i;
            if (i == A9CLUT_MAX_BANKS) { *full = 1; break; }
        }
        (void)clut_usleep(5000u);
    }
    if (rc != A9CLUT_ST_OK) return rc;

    /* 2. WRITE chunks (up to 1024 B each) */
    a9clut_rpc_write_req wreq;
    for (uint32_t off = 0;;) {
        /* This owner alone has an open BEGIN. Stop before the next chunk
         * or activating COMMIT. Once COMMIT was sent, publish its outcome. */
        if (preview_ticket && upload_replaced(preview_ticket,library->slot,st,session)) {
            abort_transfer(&rep,session);
            return AP_PREVIEW_REPLACED;
        }
        if (off == res->envelope_bytes) break;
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
        off += chunk;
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
    if (library && rc == A9CLUT_ST_BAD_ARG) {
        /* An explicit opcode rejection does not close the upload. */
        abort_transfer(&rep,session);
        return AP_PEER_INCOMPATIBLE;
    }
    if (rc != A9CLUT_ST_OK) return rc;

    uint64_t gen = (uint64_t)rep.gen_lo | ((uint64_t)rep.gen_hi << 32);
    if (session != power_session()) return A9CLUT_ST_NOT_READY;
    if (rep.bank >= A9CLUT_MAX_BANKS || !gen ||
        (activate && !activation_marker_ok(rep.style_marker,rep.bank,library!=NULL,creq->hdr.seq)))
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
    if (!res || !st || res->envelope_bytes < A9CLUT_P3_BASE_BYTES ||
        res->envelope_bytes > A9CLUT_P3_FULL_BYTES) return A9CLUT_ST_BAD_ARG;
    uint32_t session = power_session();
    if (activate) {
        int32_t rc = try_resident(res->content_sha256,st->strength,out_bank,out_marker,out_gen,session,NULL,0);
        if (rc != AP_TABLE_MISS) return rc;
    }
    return upload_in_session(res, st, activate, out_bank, out_marker, out_gen, session, NULL, 0, NULL);
}

#endif

/* ---------- Backend Initialization & Worker State Machine ---------- */

static int32_t sync_meta_from(p4l_context *ctx) {
    int16_t defaults[P4L_SLOTS][8];
    int32_t rc = ctx->ready ? p4_library_snapshot_defaults(ctx, &g_ap_snap_buf, defaults) : P4L_UNCERTAIN;
    ap_lock();
    if (rc == P4L_OK) {
        g_a9clut_ap.cached_generation = g_ap_snap_buf.generation;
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
    ui->shown_generation = g_a9clut_ap.cached_generation;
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
static uint32_t last_save_ticket;
static int32_t last_save_result;
enum recovery_mode { REC_STORAGE, REC_SELECTION, REC_METADATA };
static enum recovery_mode last_recovery;
static uint32_t revert_if_save_fails;  /* pending save ticket, set only by explicit MENU */
static int32_t completed_result, storage_result, metadata_result;
static uint64_t queued_at, started_at;
static uint32_t saved_restore_armed;
static uint32_t restore_settled, restore_settled_session;
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
static uint32_t direct_st_seen, direct_st_session;
static uint32_t restore_retries, restore_retry_session;
static uint64_t restore_retry_after_ms;
static struct {
    uint32_t power_off_cnt;
    uint32_t power_on_cnt;
    uint32_t direct_st_cnt;
    uint32_t restore_sched_cnt;
    uint32_t restore_done_cnt;
    int32_t  restore_last_rc;
} a9clut_boot_diag;
void a9clut_ap_power_on_diag(void) {
    __atomic_add_fetch(&a9clut_boot_diag.power_on_cnt, 1u, __ATOMIC_RELAXED);
}
void a9clut_ap_power_off_diag(void) {
    __atomic_add_fetch(&a9clut_boot_diag.power_off_cnt, 1u, __ATOMIC_RELAXED);
}
static int restore_session_settled(uint32_t session) {
    return __atomic_load_n(&restore_settled, __ATOMIC_ACQUIRE) &&
           __atomic_load_n(&restore_settled_session, __ATOMIC_ACQUIRE) == session;
}
int a9clut_session_needs_quiesce(void) {
    uint32_t session = power_session();
    ap_lock();
    int dirty = __atomic_load_n(&g_a9clut_ap.cp_synced, __ATOMIC_ACQUIRE) != 0u ||
        restore_session_settled(session) ||
        (g_a9clut_ap.initialized && g_a9clut_ap.active_marker != 0u &&
         g_a9clut_ap.active_session == session) ||
        (cp_peer.probed && cp_peer.session == session);
    ap_unlock();
    return dirty;
}
#endif
static void rearm_boot_restore_locked(uint32_t session, uint64_t retry_after_ms) {
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
    if (session != power_session() || restore_session_settled(session)) return;
    if (restore_retry_session != session) {
        restore_retry_session = session;
        restore_retries = 0;
        restore_retry_after_ms = 0;
    }
    if (restore_retries >= 2u) return;
    restore_retries++;
    restore_retry_after_ms = retry_after_ms;
    uint32_t zero = 0u;
    __atomic_compare_exchange_n(&saved_restore_armed, &zero, 1u, 0,
                                __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
#else
    (void)session;
    (void)retry_after_ms;
#endif
}
void a9clut_arm_saved_restore(void) {
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
    uint32_t session = power_session();
    if (restore_session_settled(session)) return;
    uint32_t zero = 0u;
    __atomic_compare_exchange_n(&saved_restore_armed, &zero, 1u, 0,
                                __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    if (__atomic_load_n(&direct_st_seen, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&direct_st_session, __ATOMIC_ACQUIRE) == session) {
        a9clut_schedule_saved_restore();
    }
#endif
}
void a9clut_note_direct_st_ready(void) {
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
    uint32_t session = power_session();
    __atomic_add_fetch(&a9clut_boot_diag.direct_st_cnt, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&direct_st_session, session, __ATOMIC_RELEASE);
    __atomic_store_n(&direct_st_seen, 1u, __ATOMIC_RELEASE);
    a9clut_schedule_saved_restore();
#endif
}
void a9clut_schedule_saved_restore(void) {
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
    uint32_t session = power_session();
    if (restore_session_settled(session)) {
        __atomic_store_n(&saved_restore_armed, 0u, __ATOMIC_RELEASE);
        return;
    }
    ap_lock();
    uint64_t wait_until = (restore_retry_session == session) ? restore_retry_after_ms : 0u;
    ap_unlock();
    if (wait_until) {
        uint64_t now = rpc_millis();
        if (!now || now < wait_until) return;
    }
    uint32_t expected=1u;
    if(!__atomic_compare_exchange_n(&saved_restore_armed,&expected,2u,0,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED))return;
    /* Already on the ordinary settings dispatch path, outside its model lock.
     * Register only: the owner performs all reads/IPC later. */
    uint32_t ticket=a9clut_worker_submit(A9CLUT_REQ_BOOT_RESTORE,P4L_OFF_SLOT,0,0,NULL);
    if (ticket) __atomic_add_fetch(&a9clut_boot_diag.restore_sched_cnt, 1u, __ATOMIC_RELAXED);
    expected=2u;
    __atomic_compare_exchange_n(&saved_restore_armed,&expected,ticket?0u:1u,0,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED);
#endif
}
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
    if (req->kind == A9CLUT_REQ_COMMIT || req->kind == A9CLUT_REQ_OFF) {
        last_save_ticket = req->gen; last_save_result = rc;
    }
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
        a9clut_worker_req canceled = g_a9clut_ap.pending_req;
        record_result(&canceled, rc);
        g_a9clut_ap.req_pending = 0; release_job();
        if (canceled.kind == A9CLUT_REQ_BOOT_RESTORE && rc == P4L_CANCELED)
            rearm_boot_restore_locked(canceled.session, 0u);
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
static int schedule(uint32_t id);
/* Call with the AP state lock held. Zero is never a work ticket. */
static uint32_t new_ticket(void) {
    uint32_t id = ++g_a9clut_ap.req_gen_counter;
    return id ? id : ++g_a9clut_ap.req_gen_counter;
}
/* Caller holds the state lock. Expiring a save must not discard MENU's
 * already-recorded request to leave the preview. A newer user selection
 * takes precedence. Never register a native callback under this lock. */
static uint32_t expire_pending(uint64_t now, int allow_restore) {
    a9clut_worker_req req = g_a9clut_ap.pending_req;
    int restore = allow_restore && now && !detached && req.gen &&
        revert_if_save_fails == req.gen && req.session == power_session() &&
        (req.kind == A9CLUT_REQ_COMMIT || req.kind == A9CLUT_REQ_OFF);
    record_result(&req, P4L_CANCELED);
    revert_if_save_fails = 0;
    if (req.kind == A9CLUT_REQ_BOOT_RESTORE)
        rearm_boot_restore_locked(req.session, 0u);
    if (restore) {
        uint32_t next = new_ticket();
        g_a9clut_ap.pending_req = (a9clut_worker_req){ .kind = A9CLUT_REQ_REVERT,
            .session = req.session, .gen = next, .slot = P4L_OFF_SLOT };
        queued_at = now;
        /* A running request will dispatch this at its usual queue boundary. */
        if (executing) return 0;
        owner = next;
        return next;
    }
    g_a9clut_ap.req_pending = 0;
    if (!executing) release_job();
    return 0;
}
static void clut_job_execute(a9clut_seq_job *j) {
    if (!j || j->magic != A9CLUT_JOB_MAGIC) return;
    uint32_t id = j->owner;
    uint64_t now = now_seconds();
    ap_lock();
    if (owner != id || executing) { ap_unlock(); return; }
    {
        a9clut_worker_req req = g_a9clut_ap.pending_req;
        if (req.session != power_session() || !now || (now >= queued_at && now - queued_at >= 15u)) {
            uint32_t next = expire_pending(now, 1);
            ap_unlock();
            if (next) schedule(next);
            return;
        }
        executing = 1;
        int revert_on_failure = req.gen == revert_if_save_fails;
        revert_if_save_fails = 0;
        g_a9clut_ap.req_pending = 0;
        running_ticket = req.gen; started_at = now;
        g_a9clut_ap.selected_card = req.card_index;
        ap_unlock();
        int32_t rc = run_request(req);
        uint64_t finished = rc < 0 ? now_seconds() : 0;
        ap_lock();
        if (req.gen == revert_if_save_fails) {
            revert_on_failure = 1;
            revert_if_save_fails = 0;
        }
        if (rc < 0 && finished && revert_on_failure && !detached && !g_a9clut_ap.req_pending &&
            req.session == power_session()) {
            /* MENU already left. Recovery can read files and talk to CP:
             * queue it behind existing playback work rather than running a
             * second transaction inside this failed save's native callback. */
            g_a9clut_ap.pending_req = (a9clut_worker_req){ .kind = A9CLUT_REQ_REVERT,
                .session = req.session, .gen = new_ticket(), .slot = P4L_OFF_SLOT };
            queued_at = finished;
            g_a9clut_ap.req_pending = 1;
        }
        record_result(&req, rc);
#if !defined(A9CLUT_NATIVE_SCALARS) && !defined(A9CLUT_LIBRARY_ONLY)
        if (req.kind == A9CLUT_REQ_BOOT_RESTORE && req.session == power_session()) {
            a9clut_boot_diag.restore_done_cnt++;
            a9clut_boot_diag.restore_last_rc = rc;
            if (rc == P4L_OK) {
                restore_retry_after_ms = 0u;
                __atomic_store_n(&restore_settled_session, req.session, __ATOMIC_RELEASE);
                __atomic_store_n(&restore_settled, 1u, __ATOMIC_RELEASE);
                __atomic_store_n(&saved_restore_armed, 0u, __ATOMIC_RELEASE);
            } else if (rc < 0) {
                rearm_boot_restore_locked(req.session, 0u);
            } else if (rc == A9CLUT_NATIVE_ONLY && cp_peer.session == req.session &&
                       cp_peer.retry_after_ms != 0) {
                rearm_boot_restore_locked(req.session, cp_peer.retry_after_ms);
            }
        }
#endif
        if (!g_a9clut_ap.req_pending) { release_job(); ap_unlock(); return; }
        /* Playback and style refreshes share this native worker thread.
         * Return it between requests. The old object's later destructor
         * cannot cancel the new owner, even if its callback arrives late. */
        uint32_t next = g_a9clut_ap.pending_req.gen;
        owner = next;
        executing = running_ticket = detached = 0;
        ap_unlock();
        schedule(next);
    }
}
static int schedule(uint32_t id) {
    void *mgr = clut_native_manager_get();
    a9clut_seq_job *j = mgr ? clut_malloc(sizeof(*j)) : NULL;
    if (!j) { cancel_waiting(id, P4L_IO); return 0; }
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
    return 1;
}

static int32_t recover_library(p4l_context *ctx, enum recovery_mode mode) {
    int32_t rc = mode == REC_METADATA ? a9clut_ap_recover_metadata(ctx) :
                 mode == REC_SELECTION ? p4_library_recover_selection(ctx) : p4_library_recover(ctx);
    if (rc == P4L_OK) last_recovery = mode;
    else __atomic_store_n(&g_a9clut_ap.metadata_valid, 0u, __ATOMIC_RELEASE);
    return rc;
}

static int32_t backend_init(enum recovery_mode mode) {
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
    if (rc == P4L_OK) rc = recover_library(ctx, mode);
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
    return backend_init(REC_STORAGE);
}

static int32_t native_slot_values(const p4l_context *ctx, uint32_t slot,
                                  const p6_settings *st, int16_t out[8]) {
    if (slot >= P4L_SLOTS || !(ctx->current.mask & (1u << slot))) return P4L_NOTFOUND;
    if (!st) st = &ctx->current.settings[slot];
    if (!p6_settings_valid(st)) return P4L_ARGUMENT;
    /* The owner worker has a verified index and its per-record defaults. */
    uint32_t record = ctx->current.slot[slot].record;
    if (!ctx->ready || record >= P4L_RECORDS) return P4L_UNCERTAIN;
    a9clut_still_adj(ctx->record_defaults[record], st, out);
    return P4L_OK;
}

static int preview_superseded(uint32_t ticket) {
    if (!ticket) return 0;
    ap_lock();
    int newer = ticket != g_a9clut_ap.req_gen_counter;
    ap_unlock();
    return newer;
}

static int32_t apply_slot(uint32_t slot, const p6_settings *st, int is_commit, uint32_t session,
                          uint32_t preview_ticket, int is_restore, int16_t eff_adj[8]) {
    p4l_context *ctx = g_a9clut_ap.lib_ctx;
    if (session != power_session() || !ctx->ready) return P4L_CANCELED;
    int32_t rc = native_slot_values(ctx, slot, st, eff_adj);
    if (rc != P4L_OK) return rc;
#ifdef A9CLUT_NATIVE_SCALARS
    (void)preview_ticket;
    (void)is_restore;
    if (!is_commit) return P4L_OK;
    return p6_library_commit(ctx, slot, &ctx->current.slot[slot].id, st);
#else
    int allow_retry = preview_ticket != 0 ||
                      (is_restore && restore_retry_session == session && restore_retries > 0u);
    int use_peer = is_commit ? 0 : peer_can_apply(session, allow_retry);
    if (session != power_session()) return P4L_CANCELED;
    if (preview_superseded(preview_ticket)) return P4L_NOOP;
    if (!is_commit && !use_peer) return A9CLUT_NATIVE_ONLY;

    p6_settings eff_st = st ? *st : ctx->current.settings[slot];
    p4l_identity identity = ctx->current.slot[slot].id;
    uint32_t bank = 0, marker = 0;
    uint64_t gen = 0;
    _Static_assert(P4L_SLOTS == A9CLUT_LIBRARY_SLOTS, "AP/CP library slots");
    a9clut_library_source library={slot,identity.revision,{0}};
    cache_copy(library.uuid,identity.uuid,sizeof(library.uuid));
    int32_t irc = AP_TABLE_MISS;
    int full = 0;
    if (preview_ticket && !is_commit) {
        /* The verified index already identifies what this row means. A CP
         * confirmation needs no filesystem data. Confirm/restore still
         * validate the backing record independently of the running peer. */
        irc = try_resident(identity.content_sha256,eff_st.strength,&bank,&marker,&gen,session,&library,1);
        if (irc != AP_TABLE_MISS) goto peer_result;
        if (preview_superseded(preview_ticket)) return P4L_NOOP;
    }
    p4_json_result *compiled = (p4_json_result *)clut_malloc(sizeof(*compiled));
    if (!compiled) return P4L_IO;
    rc = p4_library_load(ctx, &identity, compiled);
    if (rc != P4L_OK || session != power_session() || preview_superseded(preview_ticket)) {
        clut_free(compiled);
        if (session != power_session()) return P4L_CANCELED;
        return rc == P4L_OK ? P4L_NOOP : rc;
    }

    if (is_commit) {
        /* Verify the library object and save before asking CP. */
        rc = p6_library_commit(ctx, slot, &identity, &eff_st);
        if (rc != P4L_OK) {
            clut_free(compiled);
            return rc;
        }
        use_peer = peer_can_apply(session, 1);
        if (!use_peer) {
            clut_free(compiled);
            return session == power_session() ? A9CLUT_NATIVE_ONLY : P4L_UNCERTAIN;
        }
    }

    if (!preview_ticket || is_commit)
        irc = try_resident(compiled->content_sha256,eff_st.strength,&bank,&marker,&gen,session,&library,is_commit || is_restore);
    if (irc == AP_TABLE_MISS)
        irc = upload_in_session(compiled,&eff_st,1u,&bank,&marker,&gen,session,&library,preview_ticket,&full);
    clut_free(compiled);
peer_result:
    if (full) return session == power_session() ? A9CLUT_TABLES_FULL : P4L_UNCERTAIN;
    if (irc == AP_PREVIEW_REPLACED) return P4L_NOOP;
    if (irc != A9CLUT_ST_OK) {
        if (irc == AP_REPLY_UNCERTAIN || irc == AP_PEER_INCOMPATIBLE || irc == AP_SELECT_NO_ACK)
            mute_peer(session, irc == AP_SELECT_NO_ACK);
        return session == power_session() ? A9CLUT_NATIVE_ONLY : P4L_UNCERTAIN;
    }

    /* Only an acknowledged activation can publish a bank for the frame path. */
    ap_lock();
    if (session != power_session()) {
        ap_unlock();
        return P4L_UNCERTAIN;
    }
    g_a9clut_ap.active_session = session;
    g_a9clut_ap.active_generation = gen;
    g_a9clut_ap.active_marker   = marker & 255u;
    active_serial = marker >> 8;
    g_a9clut_ap.active_slot     = library.slot;
    g_a9clut_ap.active_revision = library.revision;
    cache_copy(g_a9clut_ap.active_uuid,library.uuid,sizeof(library.uuid));
    g_a9clut_ap.active_settings = eff_st;
    cache_copy(g_a9clut_ap.active_adj, eff_adj, sizeof(g_a9clut_ap.active_adj));
    /* COMMIT acknowledged the envelope CRC and requested strength; SELECT
     * checked the same resident digest and strength before acknowledging. */
    cache_copy(g_a9clut_ap.active_content_sha256, resident[bank].content_sha256,
               sizeof(g_a9clut_ap.active_content_sha256));
    g_a9clut_ap.active_strength = resident[bank].strength;
    __atomic_store_n(&g_a9clut_ap.cp_synced, 1u, __ATOMIC_RELEASE);
    ap_unlock();
    return P4L_OK;
#endif
}

uint32_t a9clut_worker_submit(uint32_t kind, uint32_t slot, uint32_t cand_or_mask,
                              uint32_t card_idx, const p6_settings *st) {
    uint32_t checked = kind & A9CLUT_REQ_FROM_SELECTOR;
    kind &= ~A9CLUT_REQ_FROM_SELECTOR;
    if (checked && kind != A9CLUT_REQ_COMMIT && kind != A9CLUT_REQ_OFF &&
        kind != A9CLUT_REQ_PREVIEW) return 0;
#ifdef A9CLUT_NATIVE_SCALARS
    if (kind == A9CLUT_REQ_QUIESCE) return 0;
#endif
    if (kind < A9CLUT_REQ_BOOT_RESTORE || kind > A9CLUT_REQ_IMPORT_EMPTY) return 0;
    uint32_t session = power_session();
    uint64_t now = now_seconds();
    ap_lock();
    /* Only a pending preview may be replaced. Do not queue storage behind
     * an operation whose native I/O may never return, or queue edits during storage. */
    /* A deferred restore must never replace a user choice, including the
     * race between its arm CAS and this lock. Explicit choices may replace
     * a queued restore just as they replace a queued preview. */
    if(kind==A9CLUT_REQ_BOOT_RESTORE &&
       (__atomic_load_n(&saved_restore_armed,__ATOMIC_ACQUIRE)!=2u || owner)) {
        ap_unlock();return 0;
    }
    /* Preview has no UI waiter. A lost callback must not strand later work. */
    if (owner && !executing && now && now >= queued_at && now - queued_at >= 15u) {
        int new_choice = kind == A9CLUT_REQ_PREVIEW || kind == A9CLUT_REQ_COMMIT ||
                         kind == A9CLUT_REQ_OFF || kind == A9CLUT_REQ_QUIESCE;
        uint32_t restore = expire_pending(now, !new_choice);
        if (restore) {
            ap_unlock(); schedule(restore);
            return kind == A9CLUT_REQ_REVERT ? restore : 0; /* not the requested metadata/storage */
        }
    }
    if (kind == A9CLUT_REQ_METADATA && owner) {
        /* Reopening during an in-flight read can follow the same ticket.
         * Never replace a preview or attach a read to an imaging job. */
        uint32_t ticket = !detached && session == g_a9clut_ap.pending_req.session &&
            g_a9clut_ap.pending_req.kind == kind ? g_a9clut_ap.pending_req.gen : 0;
        ap_unlock(); return ticket;
    }
    /* MENU may close the saving page after the worker took the request, or
     * after it published success but before the UI painted it. Follow only
     * the exact save the page was waiting for; do not queue a second SELECT. */
    if (kind == A9CLUT_REQ_REVERT && cand_or_mask && now && !detached &&
        !g_a9clut_ap.req_pending && cand_or_mask == g_a9clut_ap.req_gen_counter &&
        g_a9clut_ap.pending_req.session == session && session == power_session() &&
        (g_a9clut_ap.pending_req.kind == A9CLUT_REQ_COMMIT || g_a9clut_ap.pending_req.kind == A9CLUT_REQ_OFF)) {
        if (executing && running_ticket == cand_or_mask) {
            revert_if_save_fails = cand_or_mask;
            ap_unlock(); return cand_or_mask;
        }
        if (!owner && completed_ticket == cand_or_mask && completed_result >= 0) {
            ap_unlock(); return cand_or_mask;
        }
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
        (g_a9clut_ap.req_pending && g_a9clut_ap.pending_req.kind != A9CLUT_REQ_PREVIEW &&
         g_a9clut_ap.pending_req.kind != A9CLUT_REQ_BOOT_RESTORE)) {
        ap_unlock(); return 0;
    }
    uint32_t gen = new_ticket();
    if(kind==A9CLUT_REQ_PREVIEW || kind==A9CLUT_REQ_COMMIT || kind==A9CLUT_REQ_OFF) {
        __atomic_store_n(&restore_settled_session,session,__ATOMIC_RELEASE);
        __atomic_store_n(&restore_settled,1u,__ATOMIC_RELEASE);
        __atomic_store_n(&saved_restore_armed,0u,__ATOMIC_RELEASE); /* explicit choice wins over deferred boot restore */
    }
    uint32_t must_schedule = !owner;
    if (must_schedule) owner = gen;
    /* A confirmation can take over a queued preview's native object. Its
     * deadline starts at OK. Dial repeats alone must not keep a lost
     * preview callback alive indefinitely. */
    if (must_schedule || executing || is_storage(kind) ||
        kind == A9CLUT_REQ_COMMIT || kind == A9CLUT_REQ_OFF) queued_at = now;
    g_a9clut_ap.pending_req.session       = session;
    g_a9clut_ap.pending_req.kind          = kind;
    g_a9clut_ap.pending_req.gen           = gen;
    g_a9clut_ap.pending_req.slot          = slot;
    g_a9clut_ap.pending_req.candidate_idx = cand_or_mask;
    if (kind == A9CLUT_REQ_DELETE) g_a9clut_ap.pending_req.delete_mask = cand_or_mask;
    else g_a9clut_ap.pending_req.check_generation = checked;
    g_a9clut_ap.pending_req.card_index    = card_idx;
    g_a9clut_ap.pending_req.use_saved_settings = !st;
    if (st) g_a9clut_ap.pending_req.settings = *st;
    else    p6_settings_reset(&g_a9clut_ap.pending_req.settings);
    g_a9clut_ap.req_pending = g_a9clut_ap.worker_queued = 1u;
    g_a9clut_ap.worker_state = A9CLUT_WST_RUNNING;
    ap_unlock();
    if (must_schedule && !schedule(gen) && kind == A9CLUT_REQ_BOOT_RESTORE) return 0;
    return gen;
}

/* Runtime selection and saved selection change at different points. Only
 * publish OFF locally after the peer confirms, even if a later disk write fails. */
static int32_t stop_runtime(uint32_t session, uint32_t preview_ticket, int explicit_off) {
    if (preview_superseded(preview_ticket)) return P4L_NOOP;
#ifdef A9CLUT_NATIVE_SCALARS
    (void)explicit_off;
    return session == power_session() ? P4L_OK : P4L_CANCELED;
#else
    /* A lost resident SELECT reply can leave the CP applying that look.
     * An explicit Off gets the same one-shot identity check as another
     * selection, but only after that loss, never after an uncertain boot. */
    int use_peer = peer_can_apply(session, explicit_off && cp_peer.session == session &&
                                  cp_peer.select_retry_used);
    if (session != power_session()) return P4L_UNCERTAIN;
    if (preview_superseded(preview_ticket)) return P4L_NOOP;
    if (!use_peer) return A9CLUT_NATIVE_ONLY;
    int32_t rc = off_in_session(session);
    if (rc != A9CLUT_ST_OK) {
        if (rc == AP_REPLY_UNCERTAIN || rc == A9CLUT_ST_BAD_ARG) mute_peer(session, 0);
        return session == power_session() ? A9CLUT_NATIVE_ONLY : P4L_UNCERTAIN;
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

/* A nonzero submission ticket can already have failed synchronously (no
 * manager/allocation). Leave the page open in that case. Never create a
 * second request just to leave C6, nor arm a different owner's save. */
int a9clut_arm_save_exit(uint32_t ticket) {
    ap_lock();
    const a9clut_worker_req *r=&g_a9clut_ap.pending_req;
    int accepted=0;
    if (ticket && ticket==r->gen && r->session==power_session() && !detached &&
        (r->kind==A9CLUT_REQ_COMMIT || r->kind==A9CLUT_REQ_OFF)) {
        if (owner && (g_a9clut_ap.req_pending || running_ticket==ticket)) {
            revert_if_save_fails=ticket; accepted=1;
        } else if (last_save_ticket==ticket && last_save_result>=0) accepted=1;
    }
    ap_unlock(); return accepted;
}

/* Saving Off is independent of a peer being present to acknowledge Off. */
static int32_t commit_off(p4l_context *ctx, uint32_t session) {
    if (session != power_session()) return P4L_CANCELED;
    int32_t rc = p6_library_commit(ctx, P4L_OFF_SLOT, NULL, NULL);
    if (rc != P4L_OK) return rc;
    return stop_runtime(session, 0, 1);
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
        *result = P4L_CANCELED;
        uint32_t next = expire_pending(now, 1);
        ap_unlock();
        if (next) schedule(next);
        return 0;
    } else if (ticket == last_save_ticket) *result = last_save_result;
    else if (ticket == storage_ticket) *result = storage_result;
    else if (ticket == metadata_ticket) *result = metadata_result;
    else if (ticket == completed_ticket) *result = completed_result;
    else *result = P4L_CANCELED;
    ap_unlock(); return 0;
}
static int32_t run_request(a9clut_worker_req req) {
#ifdef A9OG_MOVIE_FRAMEWORK
    if (req.kind == A9CLUT_REQ_BOOT_RESTORE && req.session == power_session()) {
        extern void a9og_ap_restore_saved(int trigger_reconfig);
        a9og_ap_restore_saved(1);
    }
#endif
    int metadata_only = req.kind == A9CLUT_REQ_METADATA;
    enum recovery_mode recovery = metadata_only || req.kind == A9CLUT_REQ_PREVIEW ? REC_METADATA :
        (req.kind == A9CLUT_REQ_COMMIT || req.kind == A9CLUT_REQ_OFF ||
         req.kind == A9CLUT_REQ_REVERT || req.kind == A9CLUT_REQ_BOOT_RESTORE) ? REC_SELECTION : REC_STORAGE;
    int32_t init_rc = backend_init(recovery);
    if (init_rc != P4L_OK) return init_rc;
    if (req.session != power_session()) return P4L_CANCELED;
    if (req.kind == A9CLUT_REQ_PREVIEW && preview_superseded(req.gen)) return P4L_NOOP;

    if (req.kind != A9CLUT_REQ_QUIESCE && g_a9clut_ap.lib_ctx &&
        __atomic_load_n(&g_a9clut_ap.lib_ctx->cancel, __ATOMIC_ACQUIRE)) {
        (void)p4_library_resume(g_a9clut_ap.lib_ctx);
    }

    int32_t rc = P4L_OK;
    p4l_context *ctx = g_a9clut_ap.lib_ctx;
    if (req.kind != A9CLUT_REQ_QUIESCE && (!ctx->ready || last_recovery > recovery)) {
        rc = recover_library(ctx, recovery);
        if (rc != P4L_OK) return rc;
        if (req.session != power_session()) return P4L_CANCELED;
        rc = sync_meta_from(ctx);
        if (rc != P4L_OK) return rc;
    }
#ifdef A9CLUT_NATIVE_SCALARS
    if ((req.kind == A9CLUT_REQ_COMMIT || req.kind == A9CLUT_REQ_OFF) &&
        req.candidate_idx != ctx->current.generation) return P4L_CHANGED;
#else
    if ((req.kind == A9CLUT_REQ_COMMIT || req.kind == A9CLUT_REQ_OFF ||
         req.kind == A9CLUT_REQ_PREVIEW) && req.check_generation &&
        req.candidate_idx != ctx->current.generation) return P4L_CHANGED;
#endif
    uint32_t native_slot = P4L_OFF_SLOT;
    int16_t values[8];
    switch (req.kind) {
    case A9CLUT_REQ_METADATA:
        /* First init/recovery already published the snapshot. No preview,
         * runtime restore, pin/selection write, SD scan or CP transport. */
        return __atomic_load_n(&g_a9clut_ap.metadata_valid, __ATOMIC_ACQUIRE) ?
            P4L_OK : sync_meta_from(ctx);
    case A9CLUT_REQ_BOOT_RESTORE:
    case A9CLUT_REQ_REVERT: {
        native_slot = ctx->current.committed_slot;
        rc = p4_library_set_preview(ctx, NULL);
        if (rc != P4L_OK) break;
        if (native_slot == P4L_OFF_SLOT) {
            rc = stop_runtime(req.session, 0, 0);
        } else {
            rc = apply_slot(native_slot, NULL, 0, req.session, 0,
                            req.kind == A9CLUT_REQ_BOOT_RESTORE, values);
        }
        break;
    }
    case A9CLUT_REQ_PREVIEW: {
        native_slot = req.slot;
        if (native_slot == P4L_OFF_SLOT) {
            rc = stop_runtime(req.session, req.gen, 1);
        } else {
            rc = apply_slot(native_slot, req.use_saved_settings ? NULL : &req.settings,
                            0, req.session, req.gen, 0, values);
        }
        break;
    }

    case A9CLUT_REQ_COMMIT: {
        native_slot = req.slot;
        if (native_slot == P4L_OFF_SLOT) {
            rc = commit_off(ctx, req.session);
        } else {
            rc = apply_slot(native_slot, req.use_saved_settings ? NULL : &req.settings,
                            1, req.session, 0, 0, values);
        }
        sync_meta_from(ctx);
        break;
    }

    case A9CLUT_REQ_OFF: {
        rc = commit_off(ctx, req.session);
        sync_meta_from(ctx);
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
        if (active < P4L_SLOTS && (req.delete_mask & (1u << active)))
            rc = stop_runtime(req.session, 0, 0);
        unsigned flags = rc == A9CLUT_NATIVE_ONLY ? NATIVE_PARTIAL : 0;
        if (rc == P4L_OK || rc == A9CLUT_NATIVE_ONLY)
            rc = p6_library_delete_inactive(ctx, req.delete_mask);
        if (rc == P4L_OK) {
            ap_lock();
            uint64_t info = __atomic_load_n(&native_preview.info, __ATOMIC_ACQUIRE);
            uint32_t slot = native_preview.slot;
            int clear = req.session == power_session() && (uint32_t)(info >> 32) == req.session &&
                        (info & NATIVE_VALUES) && slot < P4L_SLOTS && (req.delete_mask & (1u << slot));
            if (clear) publish_native(req.session, flags, P4L_OFF_SLOT, NULL);
            ap_unlock();
            if (clear && req.session == power_session()) queue_native_refresh();
        }
        sync_meta_from(g_a9clut_ap.lib_ctx);
        break;
    }

    case A9CLUT_REQ_QUIESCE:
        a9clut_hook_power_quiesce();
        rc = P4L_OK;
        break;

    default:
        rc = P4L_ARGUMENT;
        break;
    }

    if ((rc == P4L_OK || a9clut_partial_result(rc)) &&
        (req.kind == A9CLUT_REQ_PREVIEW || req.kind == A9CLUT_REQ_COMMIT ||
         req.kind == A9CLUT_REQ_REVERT || req.kind == A9CLUT_REQ_OFF || req.kind == A9CLUT_REQ_BOOT_RESTORE)) {
        ap_lock();
        if (req.session != power_session()) {
            ap_unlock();
            return P4L_UNCERTAIN;
        }
        /* A newer cursor job may have arrived while CP was activating this
         * one. Publish the result that actually took effect before processing it. */
        unsigned flags = a9clut_partial_result(rc) ? NATIVE_PARTIAL : 0;
        if (req.kind == A9CLUT_REQ_PREVIEW) flags |= NATIVE_STAGED;
        publish_native(req.session, flags, native_slot, native_slot < P4L_SLOTS ? values : NULL);
#ifndef A9CLUT_NATIVE_SCALARS
        if (rc == P4L_OK) frame_hidden = 0u;
#endif
        ap_unlock();
        /* The stock constructor may itself take model locks and call our
         * read API. Keep the AP state lock out of that call. */
        if (req.session == power_session()) queue_native_refresh();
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
