#ifndef A9CLUT_EVF_GRID_FRAME_H
#define A9CLUT_EVF_GRID_FRAME_H
#include "evf_grid.h"

typedef struct { uint32_t ticket, epoch, slot, marker; } a9evf_grid_frame;
typedef struct { uint32_t words[A9CLUT_GRID_WORDS]; uint32_t desc[7]; } a9evf_grid_work;
/* One ordinary refresh; neither function changes the stock work slots.
 * work is private, disjoint scratch, valid until the synchronous grid copy
 * returns. The returned descriptor, not the scratch contents, is the result.
 * No table may be substituted for a disabled or unknown stock path here. */
int a9evf_grid_frame_begin(a9evf_grid_frame *);
const void *a9evf_grid_frame_project(const a9evf_grid_frame *, const void *stock_desc,
                                     a9evf_grid_work *work);
#endif
