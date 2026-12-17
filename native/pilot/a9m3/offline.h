#ifndef A9M3_PILOT_OFFLINE_H
#define A9M3_PILOT_OFFLINE_H
#include "cp/a9m3_uipc_v4.h"

/* Single-owner host test service. Context, arenas and callback user data
 * must survive close. Do not close from a callback. No device fallback. */
enum { A9_ALLOW_DATA = 1u, A9_ALLOW_CODE = 2u };
typedef struct {
    unsigned gates;
    void *context;
    PilotStatus (*read)(void *, uint32_t, void *, size_t);
    PilotStatus (*store)(void *, uint32_t, const void *, size_t);
    PilotStatus (*exchange)(void *, uint32_t, const uint8_t *, size_t, A9Status *);
} A9Backend;
const PilotCpMemApi *a9m3_offline_open(const A9Backend *);
void a9m3_offline_close(void);

#ifndef _WIN32
typedef struct {
    void *handle;
    int (*alloc)(uint32_t, void **, uint32_t, int32_t);
    void (*source)(void *, uint32_t);
    int (*send)(uint32_t, void *);
    int (*release)(uint32_t, void *);
} A9Osal;
int a9m3_mock_resolve(A9Osal *);
void a9m3_mock_unload(A9Osal *);
#endif
#endif
