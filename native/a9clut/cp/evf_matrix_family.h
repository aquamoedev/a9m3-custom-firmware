#ifndef A9CLUT_EVF_MATRIX_FAMILY_H
#define A9CLUT_EVF_MATRIX_FAMILY_H

#include <stdint.h>

/* Private to one synchronous ordinary selector-3 EVF builder. Never place
 * this on the original firmware stack or share it with another builder.
 * prepare and take run on its owner; storage lives until its last group.
 * No calls from the shared photo/RAW Block13 entry. */
typedef int16_t a9evf_endpoint_group[27];
typedef struct {
    uintptr_t block;
    uint32_t ticket;
    uint16_t diagonal[3];
    uint8_t family;
    a9evf_endpoint_group groups[16];
} a9evf_matrix_family;

/* block is the actual [E+4] of that builder. take is once per invocation,
 * before the first endpoint is used. NULL leaves the whole build native.
 * One successful take supplies ALL group reads, including repeated reads.
 * The caller keeps native weighting, corrections, overrides and slot flip. */
int a9evf_matrix_prepare(a9evf_matrix_family *f, uintptr_t block);
const a9evf_endpoint_group *a9evf_matrix_take(a9evf_matrix_family *f, uintptr_t block);

/* Zero-initialize one pass per private output slot. The native builder
 * writes only to unpublished storage. The owner must discard that output
 * on failed finish; finish alone does not publish a hardware slot. */
typedef struct {
    a9evf_matrix_family family;
    uint32_t state, next_group;
} a9evf_matrix_pass;
/* block and destination must be sampled independently from the native
 * producer ([E+4] and [F+8]). Do not infer the second from the first. */
int a9evf_matrix_pass_begin(a9evf_matrix_pass *p, uintptr_t block, uintptr_t destination);
const int16_t *a9evf_matrix_pass_read(a9evf_matrix_pass *p, uintptr_t block, uintptr_t destination, unsigned group);
int a9evf_matrix_pass_finish(a9evf_matrix_pass *p, uintptr_t block, uintptr_t destination);
#endif
