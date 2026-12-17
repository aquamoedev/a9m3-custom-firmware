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

/* do_apply == 0: validate all entries without touching memory.
 * do_apply == 1: apply atomically under IRQ mask + DACR manager domain + cache flush. */
__attribute__((noinline))
static uint32_t run_entries(const uint8_t *p, uint32_t len, int do_apply, uint32_t *first_dst)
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
    if (msg[2] != PILOT_A9M3_CP_UIPC_VER_V4 || msg[3] != 0u) {
        write_status(seq, PILOT_CP_PATCH_BAD_HEADER, target);
        return 1;
    }
    if (seq == 0u) {
        write_status(0u, PILOT_CP_PATCH_BAD_SEQUENCE, target);
        return 1;
    }

    /* 20-byte size==0 instant v4 probe (Pilot-a7c2 compatible): ACKs BAD_WIDTH (7) */
    if (len == PILOT_A9M3_CP_UIPC_PROBE &&
        rd_le16(msg + PILOT_A9M3_CP_UIPC_HDR + 4u) == 0u) {
        write_status(seq, PILOT_CP_PATCH_BAD_WIDTH, target);
        return 1;
    }

    const uint8_t *ent = msg + PILOT_A9M3_CP_UIPC_HDR;
    uint32_t ent_len = len - PILOT_A9M3_CP_UIPC_HDR;
    result = run_entries(ent, ent_len, 0, &target);
    if (result == PILOT_CP_PATCH_OK) {
        result = run_entries(ent, ent_len, 1, &target);
    }

    write_status(seq, result, target);
    return 1;
}
