#ifndef A9CLUT_LIVE_STYLE_TAG_H
#define A9CLUT_LIVE_STYLE_TAG_H
/* Three formerly zero bytes on the scoped realtime 0x402F. A CP bank
 * identifies one immutable payload and strength in this CP session. Library
 * slots can independently select that same payload. Not an exposure ID. */
enum { LIVE_TAG_MAGIC=0x53, LIVE_TAG_BANK=0x80, LIVE_TAG_SLOT=0xa0 };
#endif
