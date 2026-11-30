#include "photo_task.h"
#include "cache_common.h"

/* Only resolves color identity; does not forward or dispatch native commands.
 * Returns -1 for invalid, 0 for native, 1 for a verified resident endpoint.
 * The caller must clear prior attribution on *both* nonpositive results.
 * An old job cannot cross a CP restart: queue teardown is a sender/receiver
 * lifetime requirement, not something a bank generation authenticates. */
int a9photo_cp_resolve_job(const a9photo_settings_job *job, size_t n, a9clut_cp_selection *out) {
    if (!job || ((uintptr_t)job&7u) || n!=sizeof(*job) || !out || job->format!=A9PHOTO_JOB_V1 ||
        job->reserved || job->crc32!=~cache_crc_update(~0u,job,offsetof(a9photo_settings_job,crc32)))
        return -1;
    const uint8_t *b=job->batch;
    if (b[0]!=5 || b[2]!=0x63 || b[3]!=0x40 || job->source_sequence!=a9photo_word(b+4)) return -1;
    if (!job->generation) {
        const uint8_t *p=(const uint8_t *)job;
        for (unsigned i=16;i<offsetof(a9photo_settings_job,batch);i++) if (p[i]) return -1;
        return 0;
    }
    uint32_t bank=job->bank;
    if (!g_a9clut_cp.initialized || bank>=P6C_BANKS || job->slot>=A9CLUT_LIBRARY_SLOTS ||
        !job->revision || job->strength<10 || job->strength>100 || job->strength%10 ||
        a9photo_word(b+0x1c0)!=0x402f0005u || a9photo_word(b+0x1c4) || a9photo_word(b+0x1c8) ||
        a9photo_word(b+0x220)!=0x40440005u || a9photo_word(b+0x224) || b[0x228]>1) return -1;
    const a9clut_bank_payload *bp=a9clut_cp_bank_endpoint(bank);
    if (!bp || g_a9clut_cp.cache.bank[bank].generation!=job->generation ||
        bp->strength!=job->strength || g_a9clut_cp.recipe[bank].revision!=job->revision ||
        !cache_equal(job->uuid,g_a9clut_cp.recipe[bank].uuid,16) ||
        !cache_equal(job->content_sha256,g_a9clut_cp.published_sha[bank],32)) return -1;
    out->generation=job->generation;
    out->bank=bank;
    out->strength=job->strength;
    out->source.slot=job->slot;
    out->source.revision=job->revision;
    cache_copy(out->source.uuid,job->uuid,16);
    cache_copy(out->content_sha256,job->content_sha256,32);
    return 1;
}
