#ifndef A9CLUT_LIVE_ORIGIN_H
#define A9CLUT_LIVE_ORIGIN_H

#include <stdint.h>

/* A9M3 4.00 ordinary type-5 0x402F, 12 bytes. AP may set ONLY these
 * three bytes after proving direct ST for this exact request. All other
 * requests use native zero padding. This is provenance, not authentication. */
enum {
    A9CLUT_LIVE_ORIGIN_SIZE = 12,
    A9CLUT_LIVE_ORIGIN_OFFSET = 9
};

/* Ordinary EVF only: eligibility of the latest observed native style write,
 * not a frame identifier, an active bank check, or a consumer mode guard. */
int a9clut_cp_live_direct_st(void);
/* Changes on every guarded native write and on successful selection/Off.
 * Zero means no qualifying application. An epoch never wraps to an old one. */
uint32_t a9clut_cp_live_ticket(void);
void a9clut_cp_live_invalidate(void);

#endif
