#ifndef A9CLUT_PHOTO_LOOK_PACKET_H
#define A9CLUT_PHOTO_LOOK_PACKET_H
#include "a9clut_abi.h"
#include "a9clut_proto.h"

typedef struct {
    uint64_t generation;
    uint32_t bank, marker;
    int16_t values[8];
} a9clut_frame_look;
_Static_assert(sizeof(a9clut_frame_look) == 32, "look snapshot layout");

int a9clut_saved_still_values(int16_t out[8]);
int a9clut_ap_frame_look(a9clut_frame_look *out);
/* Qualify before the factory converter collapses native custom slots onto
 * their base style. A converted 0x402f value alone cannot identify direct ST. */
static inline int a9clut_source_is_direct_st(uint32_t selector, uint32_t base) {
    return selector == 0u && base == 0u;
}

/* Both layouts are offline fixtures. Capture is one stock 0xA50 object;
 * live is a transcript of nine discrete sends, NOT a 108-byte wire packet.
 * Caller owns all records and a current-session look. A complete transcript
 * must carry one native sequence ID. This does not imply atomic ISP use. */
enum a9clut_record_layout { A9CLUT_STILL_BATCH, A9CLUT_LIVE_TRANSCRIPT };
enum a9clut_contrast_policy { A9CLUT_CONTRAST_UNKNOWN, A9CLUT_CONTRAST_DIRECT, A9CLUT_CONTRAST_TABLE };
static inline int a9clut_project_look(uint8_t *packet, size_t bytes, unsigned layout,
        const a9clut_frame_look *look, unsigned contrast, uint32_t selector, uint32_t base) {
    static const uint16_t ids[9] = {0x402f,0x4030,0x40f3,0x40f4,0x40f5,0x4031,0x4032,0x40f6,0x40f7};
    static const uint16_t still[9] = {0x1c0,0x1cc,0x6dc,0x6e8,0x6f4,0x1d8,0x1e4,0x700,0x70c};
    static const int8_t lo[8] = {-9,-9,-9,0,-9,0,1,0}, hi[8] = {9,9,9,9,9,9,5,9};
    if (!packet || !look || !a9clut_source_is_direct_st(selector,base) ||
        !look->generation || !a9clut_is_custom_marker(look->marker) ||
        look->bank != a9clut_marker_to_bank(look->marker) ||
        (contrast != A9CLUT_CONTRAST_DIRECT && contrast != A9CLUT_CONTRAST_TABLE)) return 0;
    if (!(layout == A9CLUT_STILL_BATCH && bytes == 0xa50u) &&
        !(layout == A9CLUT_LIVE_TRANSCRIPT && bytes == 9u * 12u)) return 0;
    uint8_t *value[9];
    for (unsigned i = 0; i < 9; i++) {
        uint8_t *r = packet + (layout == A9CLUT_STILL_BATCH ? still[i] : i*12u);
        if (r[0] != 5 || r[2] != (ids[i] & 255) || r[3] != (ids[i] >> 8) || r[9] || r[10] || r[11]) return 0;
        if (layout == A9CLUT_LIVE_TRANSCRIPT)
            for (unsigned j = 4; j < 8; j++) if (r[j] != packet[j]) return 0;
        if (i && (look->values[i-1] < lo[i-1] || look->values[i-1] > hi[i-1])) return 0;
        value[i] = r + 8;
    }
    if (*value[0] != 0) return 0;
    /* All twelve bytes of the factory style record pass through unchanged.
     * The CP bank is private to the separately acknowledged look snapshot. */
    for (unsigned i = 1; i < 9; i++) {
        if (i == 1 && contrast == A9CLUT_CONTRAST_TABLE) continue;
        *value[i] = (uint8_t)look->values[i-1];
    }
    return 1;
}
#endif
