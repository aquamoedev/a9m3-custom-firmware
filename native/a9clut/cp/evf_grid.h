#ifndef A9CLUT_EVF_GRID_H
#define A9CLUT_EVF_GRID_H
#include "p6_blend.h"
enum { A9CLUT_GRID_WORDS = 405 };
/* Convert the immutable bank's materialized live grid into the contiguous
 * source consumed by the ordinary EVF. The caller supplies separate storage
 * and owns its lifetime. 1 = prepared, 0 = disabled, -1 = invalid; only
 * success writes. This does not publish a descriptor or select a frame. */
int a9clut_prepare_live_grid(const a9clut_bank_payload *bank,
                             uint32_t *dst, uint32_t capacity_words);

#endif
