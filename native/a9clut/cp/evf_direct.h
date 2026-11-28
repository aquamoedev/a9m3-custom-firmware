#ifndef A9CLUT_EVF_DIRECT_H
#define A9CLUT_EVF_DIRECT_H

#include <stdint.h>

enum {
    A9EVF_DIRECT_BLOCK_BYTES = 0x47c,
    A9EVF_DIRECT_META_BYTES = 0x28,
    A9EVF_DIRECT_RECORD_BYTES = 0x240,
    A9EVF_DIRECT_LIVE_BYTES = 0x23c
};

typedef struct {
    uint8_t block[A9EVF_DIRECT_BLOCK_BYTES];
    uint8_t meta[A9EVF_DIRECT_META_BYTES];
} a9evf_direct_pair;

/* Evidence from this invocation, not inferred from the finished bytes.
 * PRIMARY includes the non-null main lookup, the X/div/selected Y sources,
 * and the callback's companion reread, all referring to the supplied record.
 * UNCHANGED excludes auto substitution (even if it aliases the main record),
 * X fallback and late parameter/curve overrides in the outer callback. */
enum {
    A9EVF_DIRECT_ORDINARY_REBUILT = 1u << 0,
    A9EVF_DIRECT_PRIMARY = 1u << 1,
    A9EVF_DIRECT_COPIED_Y = 1u << 2,
    A9EVF_DIRECT_UNCHANGED = 1u << 3,
    A9EVF_DIRECT_REQUIRED = (1u << 4) - 1
};

/* Prepare a pair for the same unpublished slot; work_va is the native
 * address of block+4, not a host pointer. The original is 0x240 bytes.
 * A 0x23c live record has an implicit zero at +0x23c, as in the replay.
 * Return 1 and write the whole candidate, or 0 and leave out untouched.
 * out may equal factory. No slot publication or callback side effects. */
int a9evf_direct_candidate(a9evf_direct_pair *out, const a9evf_direct_pair *factory,
                           const uint8_t original[A9EVF_DIRECT_RECORD_BYTES],
                           const uint8_t *live, uint32_t live_bytes,
                           uint32_t work_va, uint32_t evidence);

#endif
