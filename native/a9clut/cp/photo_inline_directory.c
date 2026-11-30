/* Offline CP component; caller serializes activation, resolution and session
 * replacement. Directory does not replace native ownership or send anything.
 * Pass a zeroed directory to start. Never evict: losing an old association
 * could misattribute a still in flight. Capacity loss poisons the epoch. */
#include "cp_engine.h"
#include "cache_common.h"
#include "photo_inline_codec.h"

enum { DIRECTORY_LIMIT=63 };
typedef struct {
    uint32_t epoch, count, disabled;
    struct { uint8_t key[16]; a9clut_cp_selection id; } rows[DIRECTORY_LIMIT];
} directory;
#ifdef A9PHOTO_INLINE_RESEARCH
/* Offline session owner provides disjoint, aligned, zeroed storage with a
 * lifetime spanning all uses. Bind once per boot; renew only the same store. */
static directory *bound;
#endif
uint32_t a9photo_dir_bytes(void){return sizeof(directory);}
int a9photo_dir_open(directory *d,uint32_t epoch){
    if(!d || !epoch || epoch<=d->epoch)return 0;
    d->count=0; d->disabled=0; d->epoch=epoch; return 1;
}
/* Invoke while the CP's serialized owner still has this activation. The
 * caller supplies no bank/slot/identity. No active library means no entry. */
int a9photo_dir_observe(directory *d){
    a9clut_cp_selection id;
    if(!d || !d->epoch || d->disabled)return -1;
    if(!a9clut_cp_read_selection(&id))return 0;
    uint8_t key[16]; photo_inline_key((const uint8_t *)&id,key);
    for(unsigned i=0;i<d->count;i++){
        if(!cache_equal(d->rows[i].key,key,16))continue;
        if(cache_equal(&d->rows[i].id,&id,sizeof(id)))return 1;
        d->disabled=1; return -1;
    }
    if(d->count==DIRECTORY_LIMIT){d->disabled=1; return -1;}
    cache_copy(d->rows[d->count].key,key,16);
    cache_copy(&d->rows[d->count].id,&id,sizeof(id)); ++d->count; return 1;
}
#ifdef A9PHOTO_INLINE_RESEARCH
int a9photo_dir_bind(directory *d,uint32_t bytes,uint32_t epoch){
    if(!d || (uintptr_t)d%_Alignof(directory) || bytes<sizeof(*d) || (bound && bound!=d))return 0;
    if(!a9photo_dir_open(d,epoch))return 0;
    bound=d; return 1;
}
void a9photo_dir_activation(void){if(bound)(void)a9photo_dir_observe(bound);}
#endif
/* Requires disjoint directory, exclusively owned batch and output. No output
 * or batch mutation on rejection. Native-only input does not publish an ID. */
int a9photo_dir_resolve(const directory *d,uint8_t *batch,uint32_t n,a9clut_cp_selection *out){
    if(!d || !out)return -1;
    uint8_t key[16]; int rc=photo_inline_packet_key(batch,n,d->epoch,key);
    if(rc!=1)return rc;
    if(d->disabled)return -1;
    for(unsigned i=0;i<d->count;i++)if(cache_equal(key,d->rows[i].key,16)){
        const a9clut_cp_selection *id=&d->rows[i].id;
        if(photo_inline_restore(batch,n,d->epoch,(const uint8_t *)id)!=1)return -1;
        cache_copy(out,id,sizeof(*out));return 1;
    }
    return -1;
}
