#ifndef A9M3_PILOT_FRAME_H
#define A9M3_PILOT_FRAME_H
#include "pilot_runtime.h"
#define PILOT_FRAME_PREFIX 14u
/* One inline entry. The destination is a logical offset into this object's
 * code[] array. The decoder never treats it as an address to dereference. */
typedef struct { uint8_t data[PILOT_CP_BYTES], code[PILOT_CP_BYTES]; } PilotStore;
uint8_t *pilot_store_range(PilotStore *, uint64_t, size_t, int *is_code);
PilotStatus pilot_frame_apply(PilotStore *, const uint8_t *, size_t);
#endif
