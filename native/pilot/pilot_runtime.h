#ifndef A9M3_PILOT_RUNTIME_H
#define A9M3_PILOT_RUNTIME_H
#include "pilot.h"

/* Single-owner lifecycle: initialize before publishing the table; revoke it and
 * quiesce callers before close. Close drains accepted callbacks; never close
 * from a callback. Addresses below are fixture offsets, never host pointers. */
#define PILOT_AP_RO 0x10000u
#define PILOT_AP_RW 0x30000u
#define PILOT_AP_BYTES 8192u
#define PILOT_CP_DATA 0x100u
#define PILOT_CP_CODE 0x3000u
#define PILOT_CP_BYTES 8192u
#define PILOT_CP_RESERVED (PILOT_CP_CODE + 5000u)
#define PILOT_CP_RESERVED_BYTES 32u
#define PILOT_INLINE_MAX 2048u
const PilotApi *pilot_fixture_open(void);
void pilot_fixture_close(void);

/* Read-only native loader metadata. count is the required number of entries;
 * RANGE means insufficient capacity, NOT_FOUND means no exact basename. */
typedef struct { uintptr_t va, memory_size, file_size, file_offset; unsigned flags; } PilotLoad;
PilotStatus pilot_appfw_loads(PilotLoad *out, size_t capacity, size_t *count);
#endif
