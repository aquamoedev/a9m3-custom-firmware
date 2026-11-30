/* Offline ordinary-still adapter; not in the AP partition build. The sender
 * supplies an exclusively owned, disjoint output with a negotiated epoch.
 * Never transmits, waits, or modifies the original packer's object. */
#include "photo_look_packet.h"
#include "photo_inline_codec.h"
#include "cache_common.h"

typedef struct {
    uint32_t epoch;
    uint8_t wire[0xa50];
} inline_output;
_Static_assert(sizeof(inline_output)==2644,"private packet plus session input");

int a9photo_project_inline(uint32_t queue,const uint8_t *packet,size_t n,uint32_t api,
                          void *reply,size_t reply_n,const uint8_t *settings,inline_output *out){
    if(!out || !packet || n!=sizeof(out->wire) || queue!=A9CLUT_IPC_MQ_ID || api || reply || reply_n)
        return -1; /* not an ordinary invocation: no output */
    cache_copy(out->wire,packet,n);
    if(!out->epoch || !settings)return 0;
    a9clut_still_selection selected;
    if(!a9clut_apply_still_send(queue,out->wire,n,api,reply,reply_n,settings,&selected))return 0;
    /* Canonical CP selection: generation, bank, strength, digest, slot,
     * revision and UUID. Excludes AP-local sequence and eligibility word. */
    uint8_t id[72];
    cache_copy(id,&selected.table.generation,8);
    cache_copy(id+8,&selected.table.bank,4);
    cache_copy(id+12,&selected.table.strength,4);
    cache_copy(id+16,selected.table.content_sha256,32);
    cache_copy(id+48,&selected.library,24);
    if(photo_inline_encode(out->wire,n,out->epoch,id)==1)return 1;
    cache_copy(out->wire,packet,n); /* never leave an untagged partial edit */
    return 0;
}
