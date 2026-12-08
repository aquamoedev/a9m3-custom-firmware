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

enum { WS_NEW=0, WS_OPEN=1, WS_BUSY=2, WS_RETIRED=3, WS_DRAINING=4 };
int a9photo_send_workspace_open(a9photo_send_workspace *ws,uint32_t epoch){
    if(!ws || !epoch)return 0;
    uint32_t state=__atomic_load_n(&ws->state,__ATOMIC_ACQUIRE);
    if((state!=WS_NEW && state!=WS_RETIRED) || epoch<=ws->output.epoch)return 0;
    ws->output.epoch=epoch;
    __atomic_store_n(&ws->state,WS_OPEN,__ATOMIC_RELEASE);return 1;
}
void a9photo_send_workspace_retire(a9photo_send_workspace *ws){
    if(!ws)return;
    uint32_t state=__atomic_load_n(&ws->state,__ATOMIC_ACQUIRE);
    for(;;){
        if(state==WS_RETIRED || state==WS_DRAINING)return;
        uint32_t next=state==WS_BUSY ? WS_DRAINING : WS_RETIRED;
        if(__atomic_compare_exchange_n(&ws->state,&state,next,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
    }
}
void a9photo_send_workspace_call(uint32_t queue,const uint8_t *packet,size_t n,uint32_t api,
                                void *reply,size_t reply_n,const uint8_t *settings,a9photo_send_workspace *ws){
    uint32_t expected=WS_OPEN;
    if(!ws || !settings || !packet || n!=0xa50u || queue!=0x90030001u || api || reply || reply_n ||
       !__atomic_compare_exchange_n(&ws->state,&expected,WS_BUSY,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)){
        clut_exec_infra_cmd(queue,packet,n,api,reply,reply_n);
        return;
    }
    int result=a9photo_project_inline(queue,packet,n,api,reply,reply_n,settings,&ws->output);
    clut_exec_infra_cmd(queue,result==1 ? ws->output.wire : packet,n,api,reply,reply_n);
    expected=WS_BUSY;
    if(!__atomic_compare_exchange_n(&ws->state,&expected,WS_OPEN,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED))
        __atomic_store_n(&ws->state,WS_RETIRED,__ATOMIC_RELEASE);
    /* A late return cannot reopen a retired session. Already submitted native
     * work is not canceled: CP must independently enforce the wire epoch. */
}
