#ifndef A9CLUT_LIVE_STYLE_TAG_H
#define A9CLUT_LIVE_STYLE_TAG_H
#include <stdint.h>
/* A CP-issued serial for one library activation. Legacy tags begin with
 * 0x53; stock uses zero padding. Neither can decode as a serial. */
enum { LIVE_SERIAL_MAX=0x7fffffu };
static inline void live_tag_write(uint8_t *p, uint32_t s) {
    p[0]=(uint8_t)(0x80u|(s>>16)); p[1]=(uint8_t)(s>>8); p[2]=(uint8_t)s;
}
static inline uint32_t live_tag_read(const uint8_t *p) {
    return p[0]&0x80u ? ((uint32_t)(p[0]&0x7fu)<<16)|((uint32_t)p[1]<<8)|p[2] : 0u;
}
#endif
