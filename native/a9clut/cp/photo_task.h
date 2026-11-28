#ifndef A9CLUT_PHOTO_TASK_H
#define A9CLUT_PHOTO_TASK_H
#include "p6_blend.h"

/* ImageParam_Capture and Share draw from one dynamic pool. A ticket denotes
 * one occupation in this CP session, not an exposure or the task's sequence. */
#define A9PHOTO_MAX_SLOTS 490u
typedef struct {
    uint32_t base, count;
    uint32_t cell[A9PHOTO_MAX_SLOTS];
} a9photo_book;

/* One zero-initialized book per CP session; retain its serials across pool
 * activations. Serialize first use and changes of pool geometry at quiescence.
 * Only the ordinary 0x4C2CB8 continuation calls this: task is its allocation
 * (R6), image is its Image::Create result (R0), snapshot_matched is 1 only
 * if the source passed the 0xBA78CE comparison in this construction.
 * Copy/Share never call this. Returns the new ticket, or zero without
 * registering. ST classification is separate. */
uint32_t a9photo_ordinary_image_acquired(a9photo_book *book, uint32_t task,
                                        uint32_t image, int snapshot_matched);
/* Only the ordinary zero-reference return path calls this, after 0x4C1688
 * and before publishing task on the native free list at 0xBA8EA8. The native
 * caller must still own the slot exclusively. Returns whether it cleared a record. */
int a9photo_before_final_return(a9photo_book *book, uint32_t task);
/* Call only when native ST has been established for this ordinary task. */
int a9photo_bind_st(a9photo_book *book, uint32_t ticket, uint32_t task);
/* Caller must hold the original task reference AND supply its original ticket.
 * D is the SetDevelopParam color descriptor, not the separately based block. */
const a9clut_bank_payload *a9photo_lookup(const a9photo_book *book,
                                          uint32_t ticket, uint32_t d);
/* The main CC1 call supplies A. Preserve output if A[1] does not identify the owner. */
int a9photo_write_cc1(const a9photo_book *book, uint32_t ticket, uint32_t *a, int16_t out[24]);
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
int a9photo_develop_cc1(const a9photo_book *book, uint32_t *a, int16_t out[24]);
int a9photo_develop_matrix(const a9photo_book *book, const uint32_t *a,
                           uint32_t group, int16_t out[27]);
int a9photo_develop_grid(const a9photo_book *book, const uint32_t *a,
                         const int8_t **source);
/* P is the task's PQD request before it splits into per-output handles.
 * Return the owner's seven source records, without touching the native slots. */
int a9photo_pqd_sources(const a9photo_book *book, uint32_t ticket, uint32_t p,
                        const uint8_t *sources[7]);
#endif
