#include "photo_look_packet.h"
#include "photo_settings_job.h"
#include "cache_common.h"

/* Research wrapper for the existing ordinary projector. The caller owns
 * non-overlapping batch and job storage until return. Does not send or wait.
 * The return is the projection result; job.format reports a native-only job
 * separately from an unsupported/malformed invocation. */
int a9photo_ap_project_job(uint32_t queue, uint8_t *batch, size_t n, uint32_t api,
                          void *reply, size_t reply_len, const uint8_t *settings,
                          a9photo_settings_job *job) {
    if (!job) return a9clut_apply_still_send(queue,batch,n,api,reply,reply_len,settings,NULL);
    job->format=0;
    if (queue!=A9CLUT_IPC_MQ_ID || !batch || n!=A9PHOTO_BATCH_BYTES || api || reply ||
        reply_len || !settings || batch[0]!=5 || batch[2]!=0x63 || batch[3]!=0x40) return 0;
    a9clut_still_selection selection;
    int applied=a9clut_apply_still_send(queue,batch,n,api,reply,reply_len,settings,&selection);
    for (unsigned i=0;i<offsetof(a9photo_settings_job,batch);i++) ((uint8_t *)job)[i]=0;
    job->source_sequence=a9photo_word(batch+4);
    if (applied) {
        job->generation=selection.table.generation;
        job->bank=selection.table.bank;
        job->strength=selection.table.strength;
        job->slot=selection.library.slot;
        job->revision=selection.library.revision;
        cache_copy(job->uuid,selection.library.uuid,sizeof(job->uuid));
        cache_copy(job->content_sha256,selection.table.content_sha256,sizeof(job->content_sha256));
    }
    cache_copy(job->batch,batch,n);
    job->format=A9PHOTO_JOB_V1;
    job->reserved=0;
    job->crc32=~cache_crc_update(~0u,job,offsetof(a9photo_settings_job,crc32));
    return applied;
}
