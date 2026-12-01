/* Research-only synchronous adapter. No installation in partition builds. */
#include "photo_inline_project.h"
extern void clut_exec_infra_cmd(uint32_t,const void *,size_t,uint32_t,void *,size_t);

static __attribute__((noinline)) void send_candidate(uint32_t queue,const uint8_t *packet,size_t n,uint32_t api,
                        void *reply,size_t reply_n,const uint8_t *settings,uint32_t epoch){
    a9photo_inline_output copy;
    copy.epoch=epoch;
    int result=a9photo_project_inline(queue,packet,n,api,reply,reply_n,settings,&copy);
    /* Exactly one native call. Unsupported/ordinary input keeps the original
     * pointer. The private copy lives until the synchronous sender returns. */
    clut_exec_infra_cmd(queue,result==1 ? copy.wire : packet,n,api,reply,reply_n);
}

void a9photo_send_inline(uint32_t queue,const uint8_t *packet,size_t n,uint32_t api,
                        void *reply,size_t reply_n,const uint8_t *settings,uint32_t epoch){
    /* Keep disabled/unrelated traffic out of the large stack frame entirely. */
    if(!epoch || !settings || !packet || n!=0xa50u || queue!=0x90030001u || api || reply || reply_n){
        clut_exec_infra_cmd(queue,packet,n,api,reply,reply_n);
        return;
    }
    send_candidate(queue,packet,n,api,reply,reply_n,settings,epoch);
}

void a9photo_send_workspace_call(uint32_t queue,const uint8_t *packet,size_t n,uint32_t api,
                                void *reply,size_t reply_n,const uint8_t *settings,a9photo_send_workspace *ws){
    uint32_t expected=0;
    if(!ws || !settings || !packet || n!=0xa50u || queue!=0x90030001u || api || reply || reply_n ||
       !ws->output.epoch || !__atomic_compare_exchange_n(&ws->busy,&expected,1u,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)){
        clut_exec_infra_cmd(queue,packet,n,api,reply,reply_n);
        return;
    }
    int result=a9photo_project_inline(queue,packet,n,api,reply,reply_n,settings,&ws->output);
    clut_exec_infra_cmd(queue,result==1 ? ws->output.wire : packet,n,api,reply,reply_n);
    __atomic_store_n(&ws->busy,0u,__ATOMIC_RELEASE);
}
