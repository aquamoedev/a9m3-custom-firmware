#include "pilot_internal.h"

static const PilotApi api = {
    .abi_version = PILOT_ABI_VERSION,
    .struct_size = sizeof(PilotApi),
    .feature_flags = PILOT_FEATURE_APPFW_MEMORY | PILOT_FEATURE_CP_MEMORY,
    .memory_read = pilot_ap_read,
    .memory_patch = pilot_ap_patch,
    .cp_mem = &pilot_cp_table,
    .version_string = "a9m3 offline fixture / ABI 2",
};

/* Single-owner lifecycle (pilot_runtime.h); repeated opens do not acquire leases. */
static int opened;

const PilotApi *pilot_fixture_open(void)
{
    if (!opened) {
        if (!pilot_ap_open()) return NULL;
        if (!pilot_cp_open()) {
            pilot_ap_close();
            return NULL;
        }
        opened = 1;
    }
    return &api;
}

void pilot_fixture_close(void)
{
    if (!opened) return;
    pilot_cp_close(); /* Drain accepted callbacks before releasing AP storage. */
    pilot_ap_close();
    opened = 0;
}
