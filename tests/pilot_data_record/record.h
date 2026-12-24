#ifndef TEST_RECORD_H
#define TEST_RECORD_H
#include <stdint.h>

/* Private test record. Single serialized owner, no live readers or device transport.
 * The generation selects the visible bank. Never reuse an old bank while it is in use.
 * Only a whole, verified record can be published. No destination pointer in a request. */
enum { RECORD_BYTES = 4096, COMMITTED = 0, STALE = 1, CORRUPT = 2, EXHAUSTED = 3 };
typedef struct {
    uint32_t generation;
    unsigned char bank[2][RECORD_BYTES];
} TestRecord;

static inline uint32_t record_crc(const unsigned char *p) {
    uint32_t c = UINT32_MAX;
    for (unsigned i = 0; i < RECORD_BYTES; ++i) {
        c ^= p[i];
        for (unsigned b = 0; b < 8; ++b)
            c = (c >> 1) ^ ((0u - (c & 1u)) & 0xedb88320u);
    }
    return ~c;
}
int publish_record(TestRecord *record, uint32_t expected_generation, uint32_t expected_crc);
#endif
