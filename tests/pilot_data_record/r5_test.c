/* Emulator entry. One private record and one fixed-size input, no device I/O. */
#include "record.h"
int replace_record(TestRecord *record, uint32_t expected_generation, uint32_t crc,
                   const unsigned char input[RECORD_BYTES]) {
    uint32_t gen = __atomic_load_n(&record->generation, __ATOMIC_ACQUIRE);
    if (gen != expected_generation) return STALE;
    if (gen == UINT32_MAX) return EXHAUSTED;
    unsigned char *stage = record->bank[(gen + 1u) & 1u];
    const unsigned char *active = record->bank[gen & 1u];
    unsigned changed = 0;
    for (unsigned i = 0; i < RECORD_BYTES; ++i) {
        stage[i] = input[i];
        changed |= active[i] ^ stage[i];
    }
    if (!changed) return record_crc(stage) == crc ? COMMITTED : CORRUPT;
    return publish_record(record, gen, crc);
}
