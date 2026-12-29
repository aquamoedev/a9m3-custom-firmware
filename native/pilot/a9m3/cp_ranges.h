#ifndef A9M3_CP_RANGES_H
#define A9M3_CP_RANGES_H
#include "pilot.h"

/* 4.00 boot layout +0x20000, map calls from 0x108398. Never round
 * a section up to a page. Gaps, boot workspace, BSS and XIP fail closed. */
struct span { uint32_t lo, hi; };
static const struct span windows[] = {
    {0x00108000, 0x00108398}, /* only the initial boot prefix */
    {0x00128000, 0x00ccb8f0}, /* CODE */
    {0x00ccc000, 0x01373db8}, /* RO */
    {0x01374000, 0x014afc78}, /* initialized DATA, mutable at runtime */
};
/* Whole hook pages for both generations of extensions. Keep the legacy
 * shutter cave reserved even when the combined build uses AP-only sound. */
static const struct span reserved[] = {
    {0x00108398, 0x00128000}, /* stub, stack, slack, a9clut RW/RX */
    {0x00245000, 0x00246000}, {0x002b7000, 0x002b8000},
    {0x00384000, 0x00385000}, {0x00387000, 0x00388000}, {0x0038e000, 0x0038f000},
    {0x00482000, 0x00484000}, {0x00670000, 0x00671000}, {0x007ab000, 0x007ac000},
    {0x0095c000, 0x0095d000}, {0x00b2f000, 0x00b30000}, {0x00b6e000, 0x00b6f000},
    {0x00b70000, 0x00b71000}, {0x00d006a4, 0x00d02724}, {0x01151000, 0x01152000},
};

static inline int a9m3_span_allowed(uint64_t a, size_t n)
{
    if (!n || n > PILOT_CP_MEM_TRANSFER_MAX || a > UINT32_MAX) return 0;
    for (size_t i = 0; i < sizeof reserved / sizeof *reserved; ++i)
        if (a < reserved[i].hi && a + n > reserved[i].lo) return 0;
    for (size_t i = 0; i < sizeof windows / sizeof *windows; ++i)
        if (a >= windows[i].lo && a + n <= windows[i].hi) return 1;
    return 0;
}

/* Boot and RO are inspection only. No write request may mix classes. */
enum { A9_NONE, A9_CODE, A9_DATA };
static inline int a9m3_write_class(uint64_t a, size_t n)
{
    if (!a9m3_span_allowed(a, n)) return A9_NONE;
    if (a >= windows[1].lo && a < windows[1].hi) return A9_CODE;
    if (a >= windows[3].lo && a < windows[3].hi) return A9_DATA;
    return A9_NONE;
}

/* A9M3 CP UIPC v4 transport constants (MQ 0x90030001, status page pinned at
 * the top 64-byte cache line of CLUT_RW, identity-mapped in DRAM & XIP). */
#define PILOT_A9M3_CP_STATUS_VA    0x00111FC0u
#define PILOT_A9M3_CP_STATUS_BYTES 16u
#define PILOT_A9M3_CP_UIPC_ROUTE   0x90030001u
#define PILOT_A9M3_CP_UIPC_SRC     0x80020002u
#define PILOT_A9M3_CP_UIPC_TYPE    5u          /* ReceiverTaskFunc 0x504E26 routes msg[0]==5 to 0x38E2AC */
#define PILOT_A9M3_CP_UIPC_CMD     0x7Eu
#define PILOT_A9M3_CP_UIPC_VER_V4  4u
#define PILOT_A9M3_CP_UIPC_MAGIC   0x50544348u /* 'PTCH' */
#define PILOT_A9M3_CP_UIPC_INLINE  2048u
#define PILOT_A9M3_CP_UIPC_HDR     8u
#define PILOT_A9M3_CP_UIPC_ENT     6u
#define PILOT_A9M3_CP_UIPC_PROBE   20u

/* Opt-in Open Gate volatile RAM test UIPC v4 flags (msg[3]); compiled on CP
 * strictly under #ifdef A9OG_MOVIE_FRAMEWORK. flags==0 stays stock PilotApi. */
#define PILOT_A9M3_UIPC_FLAG_OG_WRITE 1u /* CODE|RO|DATA|UpperRAM write (NVRAM hard-blocked) */
#define PILOT_A9M3_UIPC_FLAG_OG_CLEAN 2u /* Read-only DCCMVAC clean before AP DMA read */

enum {
    PILOT_CP_PATCH_OK = 0,
    PILOT_CP_PATCH_BAD_LENGTH = 1,
    PILOT_CP_PATCH_BAD_HEADER = 2,
    PILOT_CP_PATCH_BAD_TARGET = 3,
    PILOT_CP_PATCH_OLD_MISMATCH = 4,
    PILOT_CP_PATCH_READBACK_MISMATCH = 5,
    PILOT_CP_PATCH_BAD_SEQUENCE = 6,
    PILOT_CP_PATCH_BAD_WIDTH = 7,
};
#endif
