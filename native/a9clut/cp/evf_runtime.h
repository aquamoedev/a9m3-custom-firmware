#ifndef A9CLUT_EVF_RUNTIME_H
#define A9CLUT_EVF_RUNTIME_H

#include <stdint.h>
#include "evf_gamma.h"

/* Supplied by the CP receiver of the AP source qualification. */
extern int a9clut_cp_live_direct_st(void);

/* 0: stock dirty compare; 1: stock ready path; 2: stock rebuild arm.
 * None of these paths publishes the active index. */
int a9evf_runtime_refresh(uint32_t context, const uint8_t *params, uint8_t *dst);
void a9evf_runtime_event(uintptr_t sp, uint32_t event, const uint8_t *first,
                        const uint8_t *second);
typedef int (*a9evf_runtime_authorize)(uint32_t owner);
int a9evf_has_authored(void);
int a9evf_after_rebuild_checked(a9evf_job *job, a9evf_runtime_authorize authorize);
int a9evf_finish_before_ready(const a9evf_job *job, uint32_t completed,
                             a9evf_runtime_authorize authorize);

#endif
