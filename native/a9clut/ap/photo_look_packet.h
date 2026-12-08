#ifndef A9CLUT_PHOTO_LOOK_PACKET_H
#define A9CLUT_PHOTO_LOOK_PACKET_H
#include "a9clut_abi.h"
#include "a9clut_proto.h"

typedef struct {
    uint64_t generation;
    uint32_t bank, marker;
    int16_t values[8];
    uint8_t content_sha256[32]; /* compiled payload_sha256 acknowledged by CP */
    uint32_t strength;
    uint32_t session;
} a9clut_frame_look;
_Static_assert(offsetof(a9clut_frame_look, generation) == 0 &&
               offsetof(a9clut_frame_look, bank) == 8 &&
               offsetof(a9clut_frame_look, marker) == 12 &&
               offsetof(a9clut_frame_look, values) == 16 &&
               offsetof(a9clut_frame_look, content_sha256) == 32 &&
               offsetof(a9clut_frame_look, strength) == 64 &&
               offsetof(a9clut_frame_look, session) == 68 &&
               sizeof(a9clut_frame_look) == 72, "look snapshot layout");

/* AP observation of the ordinary 0x4063 settings source. The recipe fields
 * identify the acknowledged publication. source_sequence is the native AP
 * settings sequence, in a different namespace from CP capture requests.
 * This object must not be used as a CP snapshot identity or wire record. */
typedef struct {
    uint64_t generation;
    uint32_t source_sequence;
    uint32_t direct_st;
    uint32_t bank;
    uint32_t strength;
    uint8_t content_sha256[32]; /* compiled payload_sha256 */
} a9clut_still_source_look;
/* Library selection, distinct from the deduplicated CP table identity. */
typedef struct {
    a9clut_still_source_look table;
    a9clut_library_source library;
} a9clut_still_selection;
_Static_assert(sizeof(a9clut_still_selection)==80 &&
               offsetof(a9clut_still_selection,library)==56,"AP still selection layout");
_Static_assert(offsetof(a9clut_still_source_look, generation) == 0 &&
               offsetof(a9clut_still_source_look, source_sequence) == 8 &&
               offsetof(a9clut_still_source_look, direct_st) == 12 &&
               offsetof(a9clut_still_source_look, bank) == 16 &&
               offsetof(a9clut_still_source_look, strength) == 20 &&
               offsetof(a9clut_still_source_look, content_sha256) == 24 &&
               sizeof(a9clut_still_source_look) == 56, "AP still source look layout");

int a9clut_saved_still_values(int16_t out[8]);
int a9clut_ap_frame_look(a9clut_frame_look *out);
int a9clut_ap_frame_selection(a9clut_frame_look *out, a9clut_library_source *library);
uint32_t a9clut_ap_live_serial(uint32_t *session);
/* Research AP only. Copy the registered ordinary settings identity during
 * its synchronous lifetime. A miss leaves out untouched. The caller must
 * supply the settings pointer and native sequence from the same invocation.
 * The native formatter must own the object for the synchronous call.
 * Same-address nesting vetoes the outer identity until it returns;
 * independently scheduled calls sharing one settings object are unsupported.
 * This is an AP observation, not evidence of a paired CP task. */
int a9clut_ap_still_identity(const void *settings, uint32_t source_sequence,
                             a9clut_still_source_look *out);
int a9clut_ap_still_selection(const void *settings, uint32_t source_sequence,
                              a9clut_still_selection *out);
/* For one formatter invocation: optional non-aliasing caller storage receives
 * the exact source used to project the completed packet on success. On a veto
 * both batch and output remain unchanged. The native sender passes NULL. */
int a9clut_apply_still_send(uint32_t queue, uint8_t *batch, size_t n, uint32_t api,
                           void *reply, size_t reply_len, const uint8_t *settings,
                           a9clut_still_selection *applied);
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
        /* Eligibility and native table bytes were verified by the caller.
         * Explicit LUT Contrast must not be discarded by the stock table path. */
        *value[i] = (uint8_t)look->values[i-1];
    }
    return 1;
}
#endif
