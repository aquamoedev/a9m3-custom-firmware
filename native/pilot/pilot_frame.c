#include "pilot_frame.h"
#include "pilot_mod_util.h"

uint8_t *pilot_store_range(PilotStore *s, uint64_t a, size_t n, int *is_code)
{
    if (!s || !is_code || !n || n > PILOT_CP_MEM_TRANSFER_MAX) return NULL;
    *is_code = a >= PILOT_CP_CODE;
    uint64_t base = *is_code ? PILOT_CP_CODE : PILOT_CP_DATA;
    if (a < base || a-base > PILOT_CP_BYTES-n) return NULL;
    if (*is_code && a < PILOT_CP_RESERVED+PILOT_CP_RESERVED_BYTES && a+n > PILOT_CP_RESERVED)
        return NULL;
    return (*is_code ? s->code : s->data) + (size_t)(a-base);
}
PilotStatus pilot_frame_apply(PilotStore *s, const uint8_t *b, size_t size)
{
    if (!b || size < PILOT_FRAME_PREFIX || b[0]!=0x7e || b[1]!=4 || b[2] || b[3] || !pm_rd_u32(b,4))
        return PILOT_STATUS_INVALID_ARGUMENT;
    size_t n = pm_rd_u16(b,12);
    if (!n || n > PILOT_INLINE_MAX || size != PILOT_FRAME_PREFIX+n) return PILOT_STATUS_RANGE;
    int code;
    uint8_t *dest = pilot_store_range(s,pm_rd_u32(b,8),n,&code);
    if (!dest || !code) return PILOT_STATUS_RANGE;
    for (size_t j=0; j<n; ++j) dest[j] = b[PILOT_FRAME_PREFIX+j];
    return PILOT_STATUS_OK;
}
