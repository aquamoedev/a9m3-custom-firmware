#ifndef PILOT_A9M3_H
#define PILOT_A9M3_H
#include "pilot.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Linux/AArch64, ILCE-9M3 4.00 only. Single owner: call before publishing
 * the table, withdraw it and stop callers before close. Keep appFw loaded.
 * AP addresses are link VAs. CP addresses are DRAM bus coordinates, not XIP.
 * No appFw in this process => CP only. CP writes are permanently disabled.
 * The owner must quiesce application threads for the entire AP patch call. */
enum { PILOT_A9M3_AP_PATCH = 1u };
const PilotApi *pilot_a9m3_open(unsigned flags);
void pilot_a9m3_close(void);

#ifdef __cplusplus
}
#endif
#endif
