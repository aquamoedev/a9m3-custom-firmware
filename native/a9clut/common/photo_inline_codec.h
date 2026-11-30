#ifndef A9PHOTO_INLINE_CODEC_H
#define A9PHOTO_INLINE_CODEC_H
#include <stdint.h>
/* Research only. Operate on a privately owned copy. Status: -1 reject,
 * 0 plain native, 1 recipe. No dispatch or runtime installation implied. */
int photo_inline_encode(uint8_t *,uint32_t,uint32_t,const uint8_t *);
int photo_inline_restore(uint8_t *,uint32_t,uint32_t,const uint8_t *);
void photo_inline_key(const uint8_t id[72],uint8_t key[16]);
int photo_inline_packet_key(const uint8_t *,uint32_t,uint32_t,uint8_t key[16]);
#endif
