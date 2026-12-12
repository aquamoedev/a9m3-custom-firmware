#include "cp/a9m3_uipc_v4.h"
#include <assert.h>
#include <string.h>

A9Arena pilot_mock_arena;
static uint8_t bytes[A9_INLINE + A9_PREFIX];
static uint32_t length, source;

int osal_valloc_msg_wait(uint32_t mq, void **out, uint32_t size, int32_t timeout)
{
    assert(mq==A9_MQ && !length && size<=sizeof bytes && timeout==0);
    length = size;
    *out = bytes;
    return 0;
}
void osal_set_msg_src(void *p, uint32_t src)
{
    assert(p==bytes);
    source = src;
}
#ifndef OMIT_FREE
int osal_free_msg(uint32_t mq, void *p)
{
    assert(mq==A9_MQ && p==bytes && length);
    length = source = 0;
    return 0;
}
#endif
int osal_snd_msg(uint32_t mq, void *p)
{
    assert(source && p==bytes && length);
    if (mq!=A9_MQ) return -1;
    int rc = a9m3_uipc_v4(&pilot_mock_arena,mq,p,length);
    if (!rc) length = source = 0;
    return rc;
}
