/* Research preparation only; never edits/releases the received OSAL message. */
#include "photo_receive_prepare.h"
#include "cache_common.h"
extern int a9photo_dir_receive(uint8_t *,uint32_t,a9clut_cp_selection *);

int a9photo_receive_prepare(const uint8_t *input,uint32_t n,uint32_t source,a9photo_received *out){
    if(!out || ((uintptr_t)out%_Alignof(a9photo_received)))return -1;
    uintptr_t a=(uintptr_t)input,b=(uintptr_t)out;
    if(n && input && (a<=b ? b-a<n : a-b<sizeof(*out)))return -1;
    out->status=0;out->reserved=0;
    for(unsigned i=0;i<sizeof(out->selection);i++)((uint8_t *)&out->selection)[i]=0;
    if(!input || n!=sizeof(out->batch) || source!=A9CLUT_IPC_AP_SRC_ID)return -1;
    cache_copy(out->batch,input,n);
    int rc=a9photo_dir_receive(out->batch,n,&out->selection);
    if(rc!=0 && rc!=1)return -1;
    out->status=rc==1 ? 2u : 1u;
    return rc;
}
