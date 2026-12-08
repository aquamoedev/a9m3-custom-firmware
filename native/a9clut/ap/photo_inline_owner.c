/* Research-only AP workspace ownership. No partition entry is redirected.
 * Static storage lasts for the AP mapping lifetime; lifecycle calls are
 * serialized externally. This does not negotiate a cross-processor epoch. */
#include "photo_inline_project.h"

static a9photo_send_workspace owned_send;
int a9photo_send_owned_open(uint32_t epoch){
    return a9photo_send_workspace_open(&owned_send,epoch);
}
void a9photo_send_owned_retire(void){
    a9photo_send_workspace_retire(&owned_send);
}
void a9photo_send_owned(uint32_t queue,const uint8_t *packet,size_t n,uint32_t api,
                        void *reply,size_t reply_n,const uint8_t *settings){
    a9photo_send_workspace_call(queue,packet,n,api,reply,reply_n,settings,&owned_send);
}
