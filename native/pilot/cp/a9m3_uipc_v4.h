#ifndef A9M3_UIPC_V4_H
#define A9M3_UIPC_V4_H
#include "a9m3/cp_ranges.h"

#define A9_MQ 0x90030001u
#define A9_PTCH 0x50544348u
#define A9_INLINE 2048u
#define A9_PREFIX 14u
/* Logical reservation for the offline linker only. No claim of a free
 * location in stock firmware. Do not remove these pages from CP reads. */
#define A9_SIM_HANDLER 0x00600000u
#define A9_SIM_STATUS  0x00601000u
static inline int a9m3_offline_class(uint64_t a, size_t n)
{
    int kind = a9m3_write_class(a, n);
    if (kind && a < A9_SIM_STATUS + 4096 && a + n > A9_SIM_HANDLER) return A9_NONE;
    return kind;
}

typedef struct { uint32_t magic, seq, result, target; } A9Status;
/* The owner supplies a separate backing array, disjoint from frame and status.
 * Bus coordinates in a message are never native pointers. */
typedef struct {
    uint8_t *bytes;
    uint32_t start, size;
    volatile A9Status *status;
} A9Arena;
enum { A9_PASS = -1, A9_OK = 0, A9_LENGTH = 1, A9_HEADER = 2,
       A9_TARGET = 3, A9_VERIFY = 5, A9_SEQUENCE = 6 };
int a9m3_uipc_v4(A9Arena *, uint32_t, const uint8_t *, uint32_t);
#endif
