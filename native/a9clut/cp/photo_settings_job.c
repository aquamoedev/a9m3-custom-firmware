#include "photo_task.h"
#include "cache_common.h"

void a9photo_source_begin(a9photo_settings_source *s) {
    __atomic_store_n(&s->published,0u,__ATOMIC_RELAXED);
    /* A reader that sees any later payload store must also see this
     * invalidation (or a newer serial) at its second stamp check. */
    __atomic_thread_fence(__ATOMIC_RELEASE);
    if (s->writers) s->overlap=1;
    if (s->writers!=UINT32_MAX) ++s->writers;
    if (s->serial!=UINT32_MAX) ++s->serial;
}
void a9photo_source_end(a9photo_settings_source *s,const a9clut_cp_selection *verified) {
    if (!s->writers || s->writers==UINT32_MAX) {
        __atomic_store_n(&s->published,0u,__ATOMIC_RELEASE);
        s->serial=UINT32_MAX;
        return;
    }
    if (--s->writers) return;
    if (verified && !s->overlap && s->serial!=UINT32_MAX) {
        for (unsigned i=0;i<sizeof(s->words)/sizeof(s->words[0]);i++) {
            uint32_t word;
            __builtin_memcpy(&word,(const uint8_t *)verified+i*sizeof(word),sizeof(word));
            __atomic_store_n(&s->words[i],word,__ATOMIC_RELAXED);
        }
        __atomic_store_n(&s->published,s->serial,__ATOMIC_RELEASE);
    }
    s->overlap=0;
}
uint32_t a9photo_source_sample(const a9photo_settings_source *s,a9clut_cp_selection *out) {
    if (!out) return 0;
    uint32_t stamp=__atomic_load_n(&s->published,__ATOMIC_ACQUIRE);
    if (!stamp) return 0;
    a9clut_cp_selection local;
    for (unsigned i=0;i<sizeof(s->words)/sizeof(s->words[0]);i++) {
        uint32_t word=__atomic_load_n(&s->words[i],__ATOMIC_RELAXED);
        __builtin_memcpy((uint8_t *)&local+i*sizeof(word),&word,sizeof(word));
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&s->published,__ATOMIC_RELAXED)!=stamp) return 0;
    cache_copy(out,&local,sizeof(local));
    return stamp;
}
int a9photo_source_unchanged(const a9photo_settings_source *s,uint32_t sample) {
    return sample && sample==__atomic_load_n(&s->published,__ATOMIC_ACQUIRE);
}

void a9photo_copy_begin(a9photo_settings_copy *c,const a9photo_settings_source *from,
                        a9photo_settings_source *to) {
    a9photo_source_begin(to);
    c->to=to;
    c->from=from;
    c->serial=a9photo_source_sample(from,&c->selected);
}
void a9photo_copy_end(a9photo_settings_copy *c,int complete) {
    if (!c->to) return;
    int stable=complete && a9photo_source_unchanged(c->from,c->serial);
    a9photo_source_end(c->to,stable ? &c->selected : NULL);
    c->to=NULL;
}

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
