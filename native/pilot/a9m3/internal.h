#ifndef PILOT_A9M3_INTERNAL_H
#define PILOT_A9M3_INTERNAL_H
#include "pilot_a9m3.h"

extern const PilotCpMemApi a9m3_cp_api;
typedef PilotStatus (*PilotRecordCall)(void *out, const void *expected, const void *next, size_t n,
                                      uint32_t offset);
void a9m3_cp_enable(int enabled);
void a9m3_cp_set_write_flags(unsigned flags);
void a9m3_cp_record_bind(PilotRecordCall record);
int a9m3_cp_allowed(uint64_t bus, size_t n);
__attribute__((visibility("hidden"))) PilotStatus a9m3_dma_read(uint64_t bus, void *out, size_t n);
__attribute__((visibility("hidden"))) PilotStatus a9m3_dma_write(uint64_t bus, const void *in, size_t n);
__attribute__((visibility("hidden"))) PilotStatus a9m3_dma_read_status(void *out, size_t n);
__attribute__((visibility("hidden"))) PilotStatus a9m3_uipc_send_v4(uint32_t addr, const uint8_t *data,
                                                                    uint32_t size, uint32_t *cp_res_out);
__attribute__((visibility("hidden"))) void a9m3_uipc_reset(void);

#ifdef PILOT_A9M3_TEST
#include <link.h>
/* Test harness supplies private storage, never another process. */
const PilotApi *a9m3_test_image(const struct dl_phdr_info *image, unsigned flags);
int a9m3_test_protection(uintptr_t addr);
PilotStatus a9m3_test_tail(void);
#endif
#endif
