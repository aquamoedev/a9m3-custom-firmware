/* A9M3 offline dispatcher. One inline entry per message, exclusive arena
 * ownership during dispatch. No OSAL hook, MMU changes or physical stores. */
#include "a9m3_uipc_v4.h"

static uint32_t le32(const uint8_t *p)
{
    return p[0] | p[1]<<8 | p[2]<<16 | (uint32_t)p[3]<<24;
}

int a9m3_uipc_v4(A9Arena *arena, uint32_t mq, const uint8_t *msg, uint32_t len)
{
    if (mq != A9_MQ || !msg || !len || msg[0] != 0x7e ||
        (len >= 4 && msg[2] == 0xf0 && msg[3] == 0x41)) return A9_PASS;
    if (!arena || !arena->status || !arena->bytes) return A9_TARGET;
    uint32_t seq = len >= 8 ? le32(msg+4) : 0;
    uint32_t target = len >= A9_PREFIX ? le32(msg+8) : 0;
    uint32_t rc = A9_LENGTH;
    if (len >= A9_PREFIX && len <= A9_PREFIX + A9_INLINE) {
        uint32_t n = msg[12] | msg[13]<<8;
        if (msg[1] != 4 || msg[2] || msg[3]) rc = A9_HEADER;
        else if (!seq) rc = A9_SEQUENCE;
        else if (!n || n != len - A9_PREFIX) rc = A9_LENGTH;
        else if (a9m3_offline_class(target,n) != A9_CODE || target < arena->start ||
                 n > arena->size || target - arena->start > arena->size - n) rc = A9_TARGET;
        else {
            volatile uint8_t *dest = arena->bytes + (target - arena->start);
            rc = A9_OK;
            for (uint32_t i=0; i<n; ++i) dest[i] = msg[A9_PREFIX+i];
            for (uint32_t i=0; i<n; ++i)
                if (dest[i] != msg[A9_PREFIX+i]) rc = A9_VERIFY;
        }
    }
    volatile A9Status *s = arena->status;
    s->magic = 0;
    s->seq = seq;
    s->result = rc;
    s->target = target;
    s->magic = A9_PTCH;
    return (int)rc;
}
