#ifndef A9CLUT_PHOTO_LOOK_PACKET_H
#define A9CLUT_PHOTO_LOOK_PACKET_H
#include "a9clut_abi.h"
#include "a9clut_proto.h"

/* Offline adapter for an ALREADY constructed 4.00 style record. Do not call
 * this on a native settings object or install it on a stock CP. The caller
 * owns this packet exclusively and holds the selected bank generation for
 * its consumer. The experiment provides those conditions in simulation. */
static inline int a9clut_project_st_packet(uint8_t *packet, size_t bytes,
        uint32_t bank, uint64_t generation, uint32_t marker) {
    if (!packet || !generation || !a9clut_is_custom_marker(marker) ||
        bank != a9clut_marker_to_bank(marker)) return 0;
    size_t off;
    if (bytes == 12u) off = 0;
    else if (bytes == 0xA50u) off = 0x1C0u;
    else return 0;
    uint8_t *r = packet + off;
    /* Narrow prototype: only project a selected look onto native ST (0).
     * All other stock styles, including FL2/FL3 and 0xff, stay unchanged. */
    if (r[0] != 5 || r[2] != 0x2f || r[3] != 0x40 ||
        r[8] || r[9] || r[10] || r[11]) return 0;
    r[8] = (uint8_t)marker;
    return 1;
}
#endif
