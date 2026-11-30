#include <assert.h>
#include "../native/a9clut/ap/ap_reply_mailbox.h"
int main(void) {
    a9clut_mailbox m = {0};
    a9clut_rpc_reply a = {.msg_type=1,.api_id=A9CLUT_IPC_API_ID,.magic=A9CLUT_RPC_MAGIC,
                          .seq=21,.op=A9CLUT_OP_BEGIN}, out={0};
    assert(mb_begin(&m,21,a.op));
    assert(!mb_begin(&m,22,a.op));
    assert(!mb_deliver(&m,&a,sizeof(a)-1));
    assert(!mb_take(&m,&out));
    mb_expire(&m);
    assert(mb_begin(&m,22,a.op));
    assert(mb_deliver(&m,&a,sizeof(a)) && !mb_take(&m,&out));
    a.seq=22;
    a.op=A9CLUT_OP_OFF;
    assert(mb_deliver(&m,&a,sizeof(a)) && !mb_take(&m,&out));
    a.op=A9CLUT_OP_BEGIN;
    assert(mb_deliver(&m,&a,sizeof(a)) && mb_take(&m,&out) && out.seq==22);
    assert(mb_begin(&m,23,a.op));
    assert(mb_move(&m,MB_WAIT,MB_COPY)); /* receiver preempted in delivery */
    mb_expire(&m);
    assert(m.state==MB_ABANDONED && !mb_begin(&m,24,a.op));
    return 0;
}
