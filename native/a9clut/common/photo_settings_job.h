#ifndef A9CLUT_PHOTO_SETTINGS_JOB_H
#define A9CLUT_PHOTO_SETTINGS_JOB_H

#include <stdint.h>
#include <stddef.h>

/* Research data contract for a single owner, within one paired power session.
 * Both processors are little endian. No pointers, runtime snapshots, capture
 * IDs, or destinations cross this boundary. This is NOT a native 0x4063
 * message. A transport must deliver one immutable whole object or none. */
#define A9PHOTO_JOB_V1 UINT32_C(0x314a3950)
enum { A9PHOTO_BATCH_BYTES = 0xa50 };
typedef struct {
    uint32_t format, source_sequence;
    uint64_t generation; /* zero: ordinary native settings, no recipe */
    uint32_t bank, strength, slot, revision;
    uint8_t uuid[16], content_sha256[32];
    uint8_t batch[A9PHOTO_BATCH_BYTES];
    uint32_t reserved, crc32; /* CRC-32 over all preceding bytes, not authentication */
} a9photo_settings_job;
_Static_assert(offsetof(a9photo_settings_job, generation)==8 &&
               offsetof(a9photo_settings_job, batch)==80 &&
               offsetof(a9photo_settings_job,crc32)==2724 &&
               sizeof(a9photo_settings_job)==2728, "photo settings job layout");

static inline uint32_t a9photo_word(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}
/* AP-side producer; caller supplies aligned, disjoint, exclusively owned
 * job storage. job->format is zero for an unsupported request. */
int a9photo_ap_project_job(uint32_t queue, const uint8_t *batch, size_t n, uint32_t api,
                          void *reply, size_t reply_len, const uint8_t *settings,
                          a9photo_settings_job *job);
#endif
