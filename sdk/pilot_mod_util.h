#ifndef A9M3_PILOT_MOD_UTIL_H
#define A9M3_PILOT_MOD_UTIL_H
#include "pilot.h"

/* The caller must receive a valid ABI header. Table presence is an advertisement,
 * not evidence of live memory access, an online CP, or a completed async job. */
#define PM_FIELD_END(type, field) (offsetof(type, field) + sizeof(((type *)0)->field))
static inline int pm_has_appfw_memory(const PilotApi *api)
{
    return api && api->abi_version == PILOT_ABI_VERSION &&
           api->struct_size >= PM_FIELD_END(PilotApi, memory_patch) &&
           (api->feature_flags & PILOT_FEATURE_APPFW_MEMORY) &&
           api->memory_read && api->memory_patch;
}
static inline int pm_has_cp_memory(const PilotApi *api)
{
    if (!api || api->abi_version != PILOT_ABI_VERSION ||
        api->struct_size < PM_FIELD_END(PilotApi, cp_mem) ||
        !(api->feature_flags & PILOT_FEATURE_CP_MEMORY) || !api->cp_mem)
        return 0;
    const PilotCpMemApi *cp = api->cp_mem;
    return cp->struct_size >= PM_FIELD_END(PilotCpMemApi, patch) &&
           cp->read && cp->write && cp->patch;
}
static inline int pm_has_cp_async(const PilotApi *api)
{
    return pm_has_cp_memory(api) &&
           api->cp_mem->struct_size >= PM_FIELD_END(PilotCpMemApi, patch_async) &&
           api->cp_mem->write_async && api->cp_mem->patch_async;
}
/* Unaligned little-endian fields. Caller has validated the enclosing span. */
static inline uint16_t pm_rd_u16(const uint8_t *b, size_t i)
{ return (uint16_t)(b[i] | ((uint16_t)b[i+1] << 8)); }
static inline uint32_t pm_rd_u32(const uint8_t *b, size_t i)
{ return pm_rd_u16(b,i) | ((uint32_t)pm_rd_u16(b,i+2) << 16); }
static inline void pm_wr_u16(uint8_t *b, size_t i, uint16_t v)
{ b[i] = (uint8_t)v; b[i+1] = (uint8_t)(v >> 8); }
static inline void pm_wr_u32(uint8_t *b, size_t i, uint32_t v)
{ pm_wr_u16(b,i,(uint16_t)v); pm_wr_u16(b,i+2,(uint16_t)(v >> 16)); }

static inline PilotStatus pm_cp_patch_idempotent(const PilotApi *api, uint64_t va,
    const void *stock, const void *replacement, size_t len, uint32_t *applied, uint32_t *skipped)
{
    uint8_t cur[64];
    if (!pm_has_cp_memory(api)) return PILOT_STATUS_UNSUPPORTED;
    if (!replacement) return PILOT_STATUS_INVALID_ARGUMENT;
    if (!len || len > sizeof(cur)) return PILOT_STATUS_RANGE;
    PilotStatus rc = api->cp_mem->read(va, cur, len);
    if (rc != PILOT_STATUS_OK) return rc;
    int same = 1, match = 1;
    for (size_t i = 0; i < len; ++i) {
        if (cur[i] != ((const uint8_t *)replacement)[i]) same = 0;
        if (stock && cur[i] != ((const uint8_t *)stock)[i]) match = 0;
    }
    if (same) { if (skipped) ++*skipped; return PILOT_STATUS_OK; }
    if (!match) return PILOT_STATUS_CONFLICT;
    rc = api->cp_mem->patch(va, cur, replacement, len);
    if (rc == PILOT_STATUS_OK && applied) ++*applied;
    return rc;
}
#undef PM_FIELD_END
#endif
