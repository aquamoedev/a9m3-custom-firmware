#ifndef PILOT_A9M3_H
#define PILOT_A9M3_H
#include "pilot.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Linux/AArch64, ILCE-9M3 4.00 only. Single owner: call before publishing
 * the table, withdraw it and stop callers before close. Keep appFw loaded.
 * AP addresses are link VAs. CP addresses are DRAM bus coordinates, not XIP.
 * Default open(0) keeps physical CP memory read-only. Opt in with
 * PILOT_A9M3_CP_DATA_WRITE (DATA via /dev/pcidma dir=1 + readback) and/or
 * PILOT_A9M3_CP_CODE_WRITE (CODE via UIPC v4 on MQ 0x90030001 + readback).
 * The paired in-process build can also opt in to the 4 KiB volatile record.
 * Async jobs copy both input buffers. Stop submissions before close, which
 * drains callbacks. Keep user data alive and never close from a callback.
 * The owner must quiesce application threads for the entire AP patch call. */
enum { PILOT_A9M3_AP_PATCH = 1u,
       /* Diagnostic only. Select exactly ./pilot-fixture.so instead of appFw. */
       PILOT_A9M3_PRIVATE_FIXTURE = 2u,
       PILOT_A9M3_CP_RECORD = 4u,
       PILOT_A9M3_CP_DATA_WRITE = 8u,
       PILOT_A9M3_CP_CODE_WRITE = 16u,
       PILOT_A9M3_CP_WRITE = PILOT_A9M3_CP_DATA_WRITE | PILOT_A9M3_CP_CODE_WRITE };
__attribute__((visibility("default"))) const PilotApi *pilot_a9m3_open(unsigned flags);
__attribute__((visibility("default"))) void pilot_a9m3_close(void);

#ifdef __cplusplus
}
#endif
#endif
