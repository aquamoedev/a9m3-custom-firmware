#include "record.h"

int publish_record(TestRecord *record, uint32_t expected_generation, uint32_t expected_crc) {
    uint32_t gen = __atomic_load_n(&record->generation, __ATOMIC_ACQUIRE);
    if (gen != expected_generation) return STALE;
    if (gen == UINT32_MAX) return EXHAUSTED;
    if (record_crc(record->bank[(gen + 1u) & 1u]) != expected_crc) return CORRUPT;
    __atomic_store_n(&record->generation, gen + 1u, __ATOMIC_RELEASE);
    return COMMITTED;
}
