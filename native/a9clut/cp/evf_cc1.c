/* Research adapter for a single synchronous execution of the regular EVF
 * CC1 wrapper. Only its private 48-byte temporary can be replaced. Never
 * save into an active/inactive slot here: the native store can be skipped.
 * The caller must capture the actual native table and adjustment from this
 * invocation, and retain its ticket from entry. Not linked into the camera. */
#include "cp_engine.h"
#include "live_origin.h"

static int ordinary_frame(const uint32_t *frame) {
    if (!frame || frame[0x84/4] != 0x246fcbu) return 0;
    const uint32_t *d = (const uint32_t *)(uintptr_t)frame[0x8c/4];
    if (!d) return 0;
    unsigned i = *(const volatile uint8_t *)(uintptr_t)0x01b7fc77u;
    uintptr_t p=d[2];
    return i < 2 && p == 0x02128228u + (i^1u)*0x1a24u + 0x674u &&
           *(const volatile uint8_t *)(p+1u)==0;
}

int a9evf_cc1_project(uint32_t *frame, uint32_t ticket, const int16_t raw[24],
                      const int16_t delta[8]) {
    if (!ticket || !ordinary_frame(frame) || !raw || !delta) return 0;
    a9clut_cp_selection s;
    if (a9clut_cp_read_applied_look(&s)!=ticket) return 0;
    const a9clut_bank_payload *bp=a9clut_cp_bank_endpoint(s.bank);
    if (!bp || s.strength!=bp->strength || (!bp->deferred_strength && bp->strength!=100u)) return 0;
    int16_t *out=(int16_t *)(void *)(frame+0x30/4);
    for (unsigned i=0;i<8;++i) {
        int base=raw[i]+delta[i];
        if (out[i]!=(int16_t)base || out[8+i]!=(int16_t)(base+raw[8+i]) ||
            out[16+i]!=(int16_t)(base+raw[16+i])) return 0;
    }
    int16_t mixed[24];
    if (!a9clut_mix_raw_cc1(mixed,raw,bp->live_cc1,bp->strength)) return 0;
    for (unsigned i=0;i<8;++i) {
        int base=mixed[i]+delta[i];
        int ends[3]={base,base+mixed[8+i],base+mixed[16+i]};
        for (unsigned j=0;j<3;++j) {
            if (ends[j]<INT16_MIN || ends[j]>INT16_MAX) return 0;
            mixed[8*j+i]=(int16_t)ends[j];
        }
    }
    if (!ordinary_frame(frame) || a9clut_cp_live_ticket()!=ticket) return 0;
    for (unsigned i=0;i<24;++i) out[i]=mixed[i];
    return 1;
}
