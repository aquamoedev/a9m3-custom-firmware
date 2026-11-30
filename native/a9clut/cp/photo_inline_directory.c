/* Research only. Activation, resolution and session replacement are serialized.
 * The CP already retains published immutable bank payloads until reset. Keep
 * their coordinates and a lookup key, not another 72-byte identity per row.
 * No eviction: ambiguity or capacity loss disables this epoch. */
#include "cp_engine.h"
#include "cache_common.h"
#include "photo_inline_codec.h"

enum { DIRECTORY_LIMIT=63 };
typedef struct {
    uint64_t generation;
    uint8_t key[16], bank, slot;
} directory_row;
typedef struct {
    uint32_t epoch, count, disabled;
    directory_row rows[DIRECTORY_LIMIT];
} directory;
_Static_assert(sizeof(directory)<=2048,"photo directory fixed RAM budget");
uint32_t a9photo_dir_bytes(void){return sizeof(directory);}
int a9photo_dir_open(directory *d,uint32_t epoch){
    if(!d || !epoch || epoch<=d->epoch)return 0;
    d->count=0; d->disabled=0; d->epoch=epoch; return 1;
}
static int publication(const directory_row *r,a9clut_cp_selection *id){
    unsigned b=r->bank;
    if(b>=P6C_BANKS || r->slot>=A9CLUT_LIBRARY_SLOTS || !r->generation)return 0;
    const a9clut_bank_payload *payload=a9clut_cp_bank_endpoint(b);
    if(!payload || g_a9clut_cp.cache.bank[b].generation!=r->generation)return 0;
    id->generation=r->generation;id->bank=b;id->strength=payload->strength;
    id->source.slot=r->slot;id->source.revision=g_a9clut_cp.recipe[b].revision;
    cache_copy(id->source.uuid,g_a9clut_cp.recipe[b].uuid,16);
    cache_copy(id->content_sha256,g_a9clut_cp.published_sha[b],32);
    return 1;
}
int a9photo_dir_observe(directory *d){
    a9clut_cp_selection id,prior;
    if(!d || !d->epoch || d->disabled)return -1;
    if(!a9clut_cp_read_selection(&id))return 0;
    if(id.bank>=P6C_BANKS || id.source.slot>=A9CLUT_LIBRARY_SLOTS || !id.generation)return -1;
    uint8_t key[16]; photo_inline_key((const uint8_t *)&id,key);
    for(unsigned i=0;i<d->count;i++){
        if(!cache_equal(d->rows[i].key,key,16))continue;
        if(publication(&d->rows[i],&prior) && cache_equal(&prior,&id,sizeof(id)))return 1;
        d->disabled=1; return -1;
    }
    if(d->count==DIRECTORY_LIMIT){d->disabled=1; return -1;}
    directory_row *r=&d->rows[d->count++];
    cache_copy(r->key,key,16);r->generation=id.generation;r->bank=(uint8_t)id.bank;r->slot=(uint8_t)id.source.slot;
    return 1;
}
int a9photo_dir_resolve(const directory *d,uint8_t *batch,uint32_t n,a9clut_cp_selection *out){
    if(!d || !out)return -1;
    uint8_t key[16]; int rc=photo_inline_packet_key(batch,n,d->epoch,key);
    if(rc!=1)return rc;
    if(d->disabled)return -1;
    for(unsigned i=0;i<d->count;i++)if(cache_equal(key,d->rows[i].key,16)){
        a9clut_cp_selection id;
        if(!publication(&d->rows[i],&id) || photo_inline_restore(batch,n,d->epoch,(const uint8_t *)&id)!=1)return -1;
        cache_copy(out,&id,sizeof(id));return 1;
    }
    return -1;
}
#ifdef A9PHOTO_INLINE_RESEARCH
/* Owned by this research CP's linker-defined BSS. Caller supplies only an
 * epoch, never memory. Cold-boot uniqueness still requires peer agreement. */
static directory owned;
/* Color boot can discard every bank while this independent BSS is retained.
 * Retire all rows before bank generations can repeat. Keep the high-water
 * epoch so the retained directory cannot reopen with the old number. A cold
 * boot with lost RAM still needs an externally unique epoch. */
void a9photo_dir_retire(void){owned.disabled=1; owned.count=0;}
int a9photo_dir_session(uint32_t epoch){return a9photo_dir_open(&owned,epoch);}
int a9photo_dir_receive(uint8_t *b,uint32_t n,a9clut_cp_selection *out){return a9photo_dir_resolve(&owned,b,n,out);}
void a9photo_dir_activation(void){if(owned.epoch)(void)a9photo_dir_observe(&owned);}
#endif
