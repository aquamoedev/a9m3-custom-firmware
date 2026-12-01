#ifndef A9PHOTO_RECEIVE_PREPARE_H
#define A9PHOTO_RECEIVE_PREPARE_H
#include "cp_engine.h"

/* Research-only caller-owned receipt. No OSAL ownership transfer. status=0
 * invalid, 1 native, 2 recipe; status is not a concurrent publication flag.
 * Hold this object until every native reader has finished. No dispatcher is
 * invoked here. Input/output must be disjoint, output aligned and writable. */
typedef struct {
    uint32_t status, reserved;
    a9clut_cp_selection selection;
    uint8_t batch[2640];
} a9photo_received;
_Static_assert(offsetof(a9photo_received,selection)==8 &&
               offsetof(a9photo_received,batch)==80 && sizeof(a9photo_received)==2720,
               "received batch layout");
/* -1 invalid/unqualified, 0 native, 1 recipe. A valid output object is cleared
 * on rejection so a prior recipe cannot survive. Invalid/aliasing output
 * arguments are untouched and must never be treated as a fresh receipt. */
int a9photo_receive_prepare(const uint8_t *,uint32_t,uint32_t,a9photo_received *);
#endif
