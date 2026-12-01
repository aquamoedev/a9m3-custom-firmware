#ifndef A9CLUT_PHOTO_TASK_H
#define A9CLUT_PHOTO_TASK_H
#include "cp_engine.h"
#include "photo_settings_job.h"
#include <stddef.h>

/* Read-only whole-job resolution within a single power session. Result 1
 * fills out; 0 (native) and -1 (invalid) leave out untouched. The receiver
 * must discard prior current-settings attribution on either result. */
int a9photo_cp_resolve_job(const a9photo_settings_job *job, size_t n, a9clut_cp_selection *out);

/* Research observer of the mutable source of a stock snapshot copy.
 * Zero-init once per CP lifetime. Serialize writer notifications with each
 * other and bracket every native writer. Sampling may overlap a writer;
 * it never waits or publishes a partial identity. */
typedef struct {
    uint32_t serial, writers, published, overlap;
    uint32_t words[sizeof(a9clut_cp_selection)/sizeof(uint32_t)];
} a9photo_settings_source;
_Static_assert(sizeof(((a9photo_settings_source *)0)->words)==sizeof(a9clut_cp_selection),
               "identity stored in whole atomic words");
void a9photo_source_begin(a9photo_settings_source *s);
void a9photo_source_end(a9photo_settings_source *s,const a9clut_cp_selection *verified);
uint32_t a9photo_source_sample(const a9photo_settings_source *s,a9clut_cp_selection *out);
int a9photo_source_unchanged(const a9photo_settings_source *s,uint32_t sample);

/* One observation per copy invocation. Source and destination are distinct
 * provenance records, not pointers into the native settings payloads.
 * All destination writers, including unqualified ones, must be observed. */
typedef struct {
    const a9photo_settings_source *from;
    a9photo_settings_source *to;
    uint32_t serial;
    a9clut_cp_selection selected;
} a9photo_settings_copy;
void a9photo_copy_begin(a9photo_settings_copy *copy,const a9photo_settings_source *from,
                        a9photo_settings_source *to);
void a9photo_copy_end(a9photo_settings_copy *copy,int complete);

/* ImageParam_Capture and Share draw from one dynamic pool. A ticket denotes
 * one occupation in this CP session, not an exposure or the task's sequence. */
#define A9PHOTO_MAX_SLOTS 490u
typedef struct {
    int8_t highlights, shadows;
    uint8_t fade;
} a9photo_tone;
_Static_assert(sizeof(a9photo_tone) == 3, "three native tone bytes");
typedef struct {
    uint32_t base, count;
    uint32_t cell[A9PHOTO_MAX_SLOTS];
    uint8_t library_slot[A9PHOTO_MAX_SLOTS]; /* published with the cell */
    a9photo_tone tone[A9PHOTO_MAX_SLOTS]; /* fade == 0xff: not observed */
} a9photo_book;

#if defined(A9CLUT_PHOTO_TASKS) && defined(A9PHOTO_INLINE_RESEARCH)
/* Serialized lifecycle only, after the heap is ready. Returned storage is
 * borrowed until close. All external callbacks must be quiesced before close;
 * an empty book alone does not establish that condition. */
void a9photo_book_boot(void);
a9photo_book *a9photo_book_prepare(void);
int a9photo_book_close(void);
int a9photo_book_accepts(const a9photo_book *book);
#endif

/* A trusted provider must attach this identity to the exact native settings
 * snapshot being compared, before the task observer runs. A previous task
 * can overwrite this shared snapshot's colors without changing its ID or
 * even its bytes. Invalidate its old provenance on that write, including
 * for later tasks whose own refresh predicate is false. No production
 * provider exists. Neither an equal sequence nor a valid bank alone proves
 * provenance. The domain tag rejects an accidental AP source record (whose
 * word here is always 1). It does not establish the association. NULL means
 * no custom look (including Off). This structure is never sent over IPC. */
#define A9PHOTO_CAPTURE_ST UINT32_C(0x43505332) /* includes library source */
typedef struct {
    uint64_t generation;
    uint32_t snapshot_id, snapshot_kind, bank, strength;
    uint8_t content_sha256[32];
    a9clut_library_source source;
} a9photo_snapshot_look;
_Static_assert(offsetof(a9photo_snapshot_look, snapshot_kind) == 12 &&
               offsetof(a9photo_snapshot_look, source) == 56 &&
               sizeof(a9photo_snapshot_look) == 80, "snapshot look layout");

/* Private to one live ordinary creation frame. Never share between frames,
 * save after unwind, or reuse without begin (which also clears on failure). */
typedef struct {
    uint32_t outer_sp, task, phase, request_id, snapshot_id;
    a9photo_snapshot_look look;
    a9photo_tone tone;
} a9photo_creation;

/* Values captured before executing CMP at 0xBA78CE, using its native SP
 * before any bridge saves. The saved words are copied by the site adapter,
 * not read via an address passed to this API. */
typedef struct {
    uint32_t sp, lr, saved_r4, saved_lr; /* [SP+8], [SP+0x14] */
    uint32_t init_lr, creation_lr;       /* [SP+0x64], [SP+0x9C] */
    uint32_t r0, r3;                    /* request ID, snapshot ID */
} a9photo_snapshot_site;

/* At 0x4C12A8: native SP, [SP+0x34] (return to the ordinary outer frame),
 * and R0 (pool take result). Start a fresh scope even for a failed take. */
int a9photo_ordinary_creation_begin(a9photo_creation *creation, uint32_t alloc_sp,
                                    uint32_t creation_lr, uint32_t task);
/* Observe only the first matching caller/frame/task at 0xBA78CE. Copy the
 * supplied snapshot identity by value, never retain its pointer. Returns 1
 * for equal captured operands even without a look; the observation cannot
 * be retried to replace a missing or rejected identity. */
int a9photo_ordinary_snapshot_observed(a9photo_creation *creation,
                                       const a9photo_snapshot_site *site,
                                       const a9photo_snapshot_look *look);
/* Observe the native refresh decision in the same constructor frame.
 * Capture the predicate there; do not reread a mutable task flag at Image
 * creation. A refresh gets its colors from current settings and cannot use
 * a look attributed only to the earlier snapshot. */
int a9photo_ordinary_source_observed(a9photo_creation *creation,
                                     uint32_t sp, uint32_t task, uint32_t refresh);
/* An observer of the source snapshot reported a write during the native
 * read interval. Withdraw only this frame's attribution. Never turn a
 * successful native Image allocation into a simulated allocation failure. */
int a9photo_ordinary_snapshot_invalidated(a9photo_creation *creation,
                                         uint32_t outer_sp, uint32_t task);
/* At the ordinary initializer BL (0xBA57F0), before running its callee.
 * Freeze the three values absent from its 512-byte destination. Only a
 * single observation of the matching frame and operands is accepted. */
int a9photo_ordinary_tone_observed(a9photo_creation *creation,
                                   uint32_t sp, uint32_t destination, uint32_t source);
/* Only at 0x4C2CB8: native SP, R6, R0 and the task word of the successful
 * Image (observed by the adapter on the native path; zero on failure).
 * This consumes the outer frame's evidence once, even on failure. Copy/Share
 * do not call this. A comparison without a matching source decision cannot
 * return a ticket. A successful registration transfers one bank reference
 * to this occupation, including the interval before ST qualification.
 * Native task ST qualification is still required before custom lookup.
 * Retain the zero-initialized book's serials across pool activations; serialize
 * first use and geometry changes at quiescence. */
uint32_t a9photo_ordinary_image_acquired(a9photo_book *book, a9photo_creation *creation,
                                        uint32_t outer_sp, uint32_t task,
                                        uint32_t image, uint32_t image_task);
/* Only the ordinary zero-reference return path calls this, after 0x4C1688
 * and before publishing task on the native free list at 0xBA8EA8. The native
 * caller must still own the slot exclusively. Clearing a pending or bound
 * record drops precisely its bank reference, independently of publication. */
int a9photo_before_final_return(a9photo_book *book, uint32_t task);
/* Call only when direct native ST has independently been established for
 * this ordinary task. A conflicting native task mode or color space vetoes
 * the occupation until final return; matching bytes do not establish ST. */
int a9photo_bind_st(a9photo_book *book, uint32_t ticket, uint32_t task);
/* The caller holds the task reference. Read only a bound occupation; the
 * slot is from its historical snapshot, never from the current selection. */
int a9photo_read_selection(const a9photo_book *book, uint32_t ticket, uint32_t task,
                           a9clut_cp_selection *out);
/* Same held task and bound ticket contract. A missing sample is not zero. */
int a9photo_read_tone(const a9photo_book *book, uint32_t ticket, uint32_t task,
                      a9photo_tone *out);
/* Caller must hold the original task reference AND supply its original ticket.
 * D is the SetDevelopParam color descriptor, not the separately based block. */
const a9clut_bank_payload *a9photo_lookup(const a9photo_book *book,
                                          uint32_t ticket, uint32_t d);
/* The direct CC1 caller supplies both native tables. A[1] identifies the
 * owner and B[2] must point at that owner's observed choice record. Neither
 * a matching mode byte nor a descriptor reconstructed by the caller suffices. */
int a9photo_write_cc1(const a9photo_book *book, uint32_t ticket, uint32_t *a,
                      const uint32_t *table_b, int16_t out[24]);
int a9photo_write_matrix(const a9photo_book *book, uint32_t ticket, const uint32_t *a,
                         uint32_t group, int16_t out[27]);
/* Select from the bound photo recipe using A[1]. On success, *source is the
 * immutable photo grid, or NULL if the recipe disables it. On failure or
 * without a bound recipe, leave *source untouched. */
int a9photo_grid_source(const a9photo_book *book, uint32_t ticket, const uint32_t *a,
                        const int8_t **source);
/* Ordinary 0xEB DevIPParallel, on the synchronous path that holds the
 * native Image reference. No ticket argument crosses the stock color ABI.
 * Never use these entries for PQD, queued work, or a bare saved descriptor. */
int a9photo_develop_cc1(const a9photo_book *book, uint32_t *a, const uint32_t *table_b,
                        int16_t out[24]);
/* Research: the caller has observed these three distinct inputs in the
 * same ordinary stock main-CC1 call. raw is its selected B,dA1,dA2,
 * delta the actual dynamic adjustments, expanded the final 48 bytes.
 * The caller holds the task and separate output until consumption. */
typedef struct {
    const int16_t *raw, *delta, *expanded;
} a9photo_cc1_input;
int a9photo_develop_observed_cc1(const a9photo_book *book, const uint32_t *a,
    const uint32_t *table_b, const a9photo_cc1_input *in, int16_t out[24]);
int a9photo_develop_matrix(const a9photo_book *book, const uint32_t *a,
                           uint32_t group, int16_t out[27]);
/* Synchronous ordinary photo caller, after full native output was written.
 * factory is the selected three-endpoint family for this call, observed its
 * expanded result for group. Supply the resolved family (not the mode ID)
 * and number of accessible halfwords. Compact families have no group axis. */
typedef struct {
    const int16_t *factory, *observed;
    uint32_t family, terms;
} a9photo_matrix_input;
int a9photo_develop_observed_matrix(const a9photo_book *book, const uint32_t *a,
    uint32_t group, const a9photo_matrix_input *in, int16_t out[27]);
int a9photo_develop_grid(const a9photo_book *book, const uint32_t *a,
                         const int8_t **source);
/* P is the task's PQD request before it splits into per-output handles.
 * Return the owner's seven source records, without touching the native slots. */
int a9photo_pqd_sources(const a9photo_book *book, uint32_t ticket, uint32_t p,
                        const uint8_t *sources[7]);
/* Only for a direct photo invocation already traced to this held task.
 * The caller supplies the resolved stock record, the originally requested
 * column, and the actual consumer's Y/segment pointers. Equal bytes alone
 * do not identify a task, output, or direct path. The caller owns the result
 * through the native read; it must not alias any input or native working
 * area. On rejection the result is left untouched. */
typedef struct {
    const uint8_t *record;
    const uint32_t *y, *segments;
    uint32_t column;
} a9photo_direct_input;
typedef struct {
    _Alignas(4) uint8_t curve[A9CLUT_CP_GAMMA_REC_BYTES];
    uint32_t segments[12];
} a9photo_direct_output;
int a9photo_direct_gamma(const a9photo_book *book, uint32_t ticket, uint32_t task,
                         const a9photo_direct_input *in, a9photo_direct_output *out);
#endif
