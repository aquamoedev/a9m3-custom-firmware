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

/* One zero-initialized book per CP session. Reconfigure at a quiescent pool
 * boundary only; retain the book (and its serials) across pool activations. */
int a9photo_configure(a9photo_book *book, uint32_t base, uint32_t count);
uint32_t a9photo_take(a9photo_book *book, uint32_t task);
/* Only the owner of a proven ordinary ST capture may call this once. Shared
 * and derived objects start unbound. Do not infer ST from the active bank. */
int a9photo_bind_st(a9photo_book *book, uint32_t ticket);
/* Caller must hold the original task reference AND supply its original ticket.
 * D is the SetDevelopParam color descriptor, not the separately based block. */
const a9clut_bank_payload *a9photo_lookup(const a9photo_book *book,
                                          uint32_t ticket, uint32_t d);
/* The main CC1 call supplies A. Preserve output if A[1] does not identify the owner. */
int a9photo_write_cc1(const a9photo_book *book, uint32_t ticket, uint32_t *a, int16_t out[24]);
int a9photo_return(a9photo_book *book, uint32_t ticket);
#endif
