/* ============================================================================
 * Sony A9M3 (4.00) CP-Side Pilot UIPC v4 Patch Handler (ARMv7-A Thumb-2)
 *
 * Coexists with a9clut (api_id 0x41F0) on MQ 0x90030001.
 * Status page is pinned by cp_layout.ld at 0x00111FC0 (top 64-byte cache line
 * of CLUT_RW, identity-mapped DRAM in both DRAM and XIP boot modes).
 * ============================================================================ */
#include "cp_engine.h"
#include "a9m3/cp_ranges.h"

typedef struct {
    uint32_t magic;
    uint32_t seq;
    uint32_t result;
    uint32_t target;
} a9m3_uipc_status_page;

_Static_assert(sizeof(a9m3_uipc_status_page) == PILOT_A9M3_CP_STATUS_BYTES,
               "CP UIPC v4 status page must be 16 bytes");

__attribute__((section(".pilot_status"), aligned(64), used))
volatile a9m3_uipc_status_page a9m3_cp_uipc_v4_status;

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void cp_clean_dcache(uint32_t start, uint32_t size)
{
#ifdef __arm__
    uint32_t ca = start & ~31u;
    uint32_t ce = start + size;
    if (ce < start) ce = 0xFFFFFFFFu;
    __asm__ volatile("dsb" ::: "memory");
    while (ca < ce) {
        __asm__ volatile("mcr p15, 0, %0, c7, c10, 1" :: "r"(ca) : "memory"); /* DCCMVAC */
        if (ca > 0xFFFFFFFFu - 32u) break;
        ca += 32u;
    }
    __asm__ volatile("dsb" ::: "memory");
#else
    (void)start;
    (void)size;
#endif
}

static void write_status(uint32_t seq, uint32_t result, uint32_t target)
{
    a9m3_cp_uipc_v4_status.magic = 0u;
    a9m3_cp_uipc_v4_status.seq = seq;
    a9m3_cp_uipc_v4_status.result = result;
    a9m3_cp_uipc_v4_status.target = target;
    __asm__ volatile("dmb sy" ::: "memory");
    a9m3_cp_uipc_v4_status.magic = PILOT_A9M3_CP_UIPC_MAGIC;
    cp_clean_dcache((uint32_t)(uintptr_t)&a9m3_cp_uipc_v4_status,
                    (uint32_t)sizeof(a9m3_cp_uipc_v4_status));
}

void a9m3_cp_uipc_v4_boot_init(void)
{
    a9m3_cp_uipc_v4_status.magic = 0u;
    a9m3_cp_uipc_v4_status.seq = 0u;
    a9m3_cp_uipc_v4_status.result = 0u;
    a9m3_cp_uipc_v4_status.target = 0u;
    cp_clean_dcache((uint32_t)(uintptr_t)&a9m3_cp_uipc_v4_status,
                    (uint32_t)sizeof(a9m3_cp_uipc_v4_status));
}

#ifdef A9OG_MOVIE_FRAMEWORK
/* All 15 non-null NVRAM saved RAM blocks verified in ILCE-9M3 fw 4.00
 * (0x13c0534 addresses / 0x13c05fc lengths, collapsed into 4 sorted spans).
 * Any OG volatile RAM write overlapping even 1 byte is hard-rejected. */
static const struct span og_nvram_forbidden[] = {
    { 0x01B03048u, 0x01B03148u }, /* id 0x30072 (256 B) */
    { 0x01B033C8u, 0x01B03588u }, /* id 0x30137 + 0x3015a (448 B) */
    { 0x01B77C2Au, 0x01B77D2Eu }, /* id 0x300af + 0x3008e (260 B) */
    { 0x01BD45AFu, 0x01BD4747u }, /* id 0x30074 + 0x30019 + 0x30089..0x30147 + 0x30114 (408 B) */
};

static const struct span og_upper_ram = { 0x01B00000u, 0x02800000u };

static int og_in_upper_ram(uint32_t dst, uint32_t sz)
{
    if (!sz || dst > 0xFFFFFFFFu - sz) return 0;
    return dst >= og_upper_ram.lo && (dst + sz) <= og_upper_ram.hi;
}

static int og_hits_nvram(uint32_t dst, uint32_t sz)
{
    uint32_t end = dst + sz;
    for (size_t i = 0; i < sizeof(og_nvram_forbidden) / sizeof(*og_nvram_forbidden); ++i) {
        if (dst < og_nvram_forbidden[i].hi && end > og_nvram_forbidden[i].lo)
            return 1;
    }
    return 0;
}

static int og_write_target_allowed(uint32_t dst, uint32_t sz)
{
    if (!sz || sz > PILOT_A9M3_CP_UIPC_INLINE || dst > 0xFFFFFFFFu - sz) return 0;
    /* Stock CODE & DATA (already enforces reserved[] exclusions) */
    if (a9m3_write_class(dst, sz) != A9_NONE) return 1;
    /* Seg 2 RO [0x00CCC000, 0x01373DB8) via a9m3_span_allowed (enforces reserved[]) */
    if (a9m3_span_allowed(dst, sz) && dst >= windows[2].lo && (dst + sz) <= windows[2].hi)
        return 1;
    /* Upper CP RAM [0x01B00000, 0x02800000) with hard NVRAM deny-list */
    if (og_in_upper_ram(dst, sz) && !og_hits_nvram(dst, sz))
        return 1;
    return 0;
}

static int og_clean_target_allowed(uint32_t dst, uint32_t sz)
{
    if (!sz || sz > PILOT_CP_MEM_TRANSFER_MAX || dst > 0xFFFFFFFFu - sz) return 0;
    return a9m3_span_allowed(dst, sz) || og_in_upper_ram(dst, sz);
}
#endif

/* do_apply == 0: validate all entries without touching memory.
 * do_apply == 1: apply atomically under IRQ mask + DACR manager domain + cache flush. */
__attribute__((noinline))
static uint32_t run_entries(const uint8_t *p, uint32_t len, int do_apply,
                            uint8_t flags, uint32_t *first_dst)
{
#ifdef __arm__
    uint32_t cpsr = 0u, dacr = 0u;
    if (do_apply) {
        uint32_t mgr = 0xFFFFFFFFu;
        __asm__ volatile(
            "mrs %0, cpsr\n\t"
            "cpsid i\n\t"
            "mrc p15, 0, %1, c3, c0, 0\n\t"
            "mcr p15, 0, %2, c3, c0, 0\n\t"
            "isb\n\t"
            : "=&r"(cpsr), "=&r"(dacr)
            : "r"(mgr)
            : "memory");
    }
#endif
    const uint8_t *end = p + len;
    uint32_t res = PILOT_CP_PATCH_OK;
    int seen = 0;

    while (p < end) {
        if ((uint32_t)(end - p) < PILOT_A9M3_CP_UIPC_ENT) {
            res = PILOT_CP_PATCH_BAD_LENGTH;
            break;
        }
        uint32_t dst = rd_le32(p);
        uint32_t sz = rd_le16(p + 4u);
        p += PILOT_A9M3_CP_UIPC_ENT;
        if (!seen) {
            seen = 1;
            if (first_dst) *first_dst = dst;
        }
        if (!do_apply) {
            if (sz == 0u) {
                res = PILOT_CP_PATCH_BAD_WIDTH;
                break;
            }
            if (sz > PILOT_A9M3_CP_UIPC_INLINE || sz > (uint32_t)(end - p)) {
                res = PILOT_CP_PATCH_BAD_LENGTH;
                break;
            }
#ifdef A9OG_MOVIE_FRAMEWORK
            if (flags == PILOT_A9M3_UIPC_FLAG_OG_WRITE) {
                if (!og_write_target_allowed(dst, sz)) {
                    res = PILOT_CP_PATCH_BAD_TARGET;
                    break;
                }
            } else
#else
            (void)flags;
#endif
            if (a9m3_write_class(dst, sz) == A9_NONE) {
                res = PILOT_CP_PATCH_BAD_TARGET;
                break;
            }
            p += sz;
        } else {
            volatile uint8_t *d = (volatile uint8_t *)(uintptr_t)dst;
            for (uint32_t i = 0u; i < sz; ++i) {
                uint8_t v = *p++;
                d[i] = v;
                if (d[i] != v) res = PILOT_CP_PATCH_READBACK_MISMATCH;
            }
#ifdef __arm__
            uint32_t ca = dst & ~31u;
            uint32_t ce = dst + sz;
            while (ca < ce) {
                __asm__ volatile("mcr p15, 0, %0, c7, c10, 1" :: "r"(ca) : "memory"); /* DCCMVAC */
                if (ca > 0xFFFFFFFFu - 32u) break;
                ca += 32u;
            }
#endif
        }
    }

    if (!seen && res == PILOT_CP_PATCH_OK) res = PILOT_CP_PATCH_BAD_LENGTH;

#ifdef __arm__
    if (do_apply) {
        uint32_t zero = 0u;
        __asm__ volatile(
            "dsb\n\t"
            "mcr p15, 0, %0, c7, c1, 0\n\t"  /* ICIALLUIS */
            "mcr p15, 0, %0, c7, c1, 6\n\t"  /* BPIALLIS */
            "dsb\n\t"
            "isb\n\t"
            "mcr p15, 0, %1, c3, c0, 0\n\t"  /* restore DACR */
            "isb\n\t"
            "msr cpsr_c, %2\n\t"
            :
            : "r"(zero), "r"(dacr), "r"(cpsr)
            : "memory");
    }
#endif
    return res;
}

int32_t a9m3_cp_uipc_v4_handle(const uint8_t *msg, int32_t msg_size)
{
    if (!msg || msg_size < 2 ||
        msg[0] != PILOT_A9M3_CP_UIPC_TYPE || msg[1] != PILOT_A9M3_CP_UIPC_CMD)
        return 0;
    /* Never intercept a9clut private RPC frames (api_id 0x41F0 at bytes 2..3) */
    if (msg_size >= 4 && msg[2] == 0xF0u && msg[3] == 0x41u)
        return 0;

    uint32_t len = (uint32_t)msg_size;
    uint32_t seq = len >= 8u ? rd_le32(msg + 4u) : 0u;
    uint32_t target = len >= (PILOT_A9M3_CP_UIPC_HDR + PILOT_A9M3_CP_UIPC_ENT)
                      ? rd_le32(msg + PILOT_A9M3_CP_UIPC_HDR) : 0u;
    uint32_t result = PILOT_CP_PATCH_BAD_LENGTH;

    if (len < PILOT_A9M3_CP_UIPC_HDR) {
        write_status(seq, PILOT_CP_PATCH_BAD_LENGTH, target);
        return 1;
    }
    uint8_t flags = msg[3];
    if (msg[2] != PILOT_A9M3_CP_UIPC_VER_V4 ||
#ifdef A9OG_MOVIE_FRAMEWORK
        (flags != 0u &&
         flags != PILOT_A9M3_UIPC_FLAG_OG_WRITE &&
         flags != PILOT_A9M3_UIPC_FLAG_OG_CLEAN)
#else
        flags != 0u
#endif
    ) {
        write_status(seq, PILOT_CP_PATCH_BAD_HEADER, target);
        return 1;
    }
    if (seq == 0u) {
        write_status(0u, PILOT_CP_PATCH_BAD_SEQUENCE, target);
        return 1;
    }

#ifdef A9OG_MOVIE_FRAMEWORK
    /* Read-only CP D-cache clean helper (14 B: hdr 8 B + dst 4 B + sz 2 B) */
    if (flags == PILOT_A9M3_UIPC_FLAG_OG_CLEAN) {
        if (len != PILOT_A9M3_CP_UIPC_HDR + PILOT_A9M3_CP_UIPC_ENT) {
            write_status(seq, PILOT_CP_PATCH_BAD_LENGTH, target);
            return 1;
        }
        uint32_t clean_sz = rd_le16(msg + PILOT_A9M3_CP_UIPC_HDR + 4u);
        if (clean_sz == 0u) {
            write_status(seq, PILOT_CP_PATCH_BAD_WIDTH, target);
            return 1;
        }
        if (!og_clean_target_allowed(target, clean_sz)) {
            write_status(seq, PILOT_CP_PATCH_BAD_TARGET, target);
            return 1;
        }
        cp_clean_dcache(target, clean_sz);
        write_status(seq, PILOT_CP_PATCH_OK, target);
        return 1;
    }
#endif

    /* 20-byte size==0 instant v4 probe (Pilot-a7c2 compatible): ACKs BAD_WIDTH (7) */
    if (flags == 0u && len == PILOT_A9M3_CP_UIPC_PROBE &&
        rd_le16(msg + PILOT_A9M3_CP_UIPC_HDR + 4u) == 0u) {
        write_status(seq, PILOT_CP_PATCH_BAD_WIDTH, target);
        return 1;
    }

    const uint8_t *ent = msg + PILOT_A9M3_CP_UIPC_HDR;
    uint32_t ent_len = len - PILOT_A9M3_CP_UIPC_HDR;
    result = run_entries(ent, ent_len, 0, flags, &target);
    if (result == PILOT_CP_PATCH_OK) {
        result = run_entries(ent, ent_len, 1, flags, &target);
    }

    write_status(seq, result, target);
    return 1;
}
