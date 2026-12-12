/* Build against both the local SDK and the unmodified reference on AArch64.
 * These are ABI checks, not a firmware entry point. */
#include "pilot.h"
#define CHECK(x) _Static_assert((x), #x)
#define OFFSET(t, f, n) CHECK(offsetof(t, f) == (n))
CHECK(sizeof(void *) == 8);
CHECK(PILOT_ABI_VERSION == 2 && sizeof(PilotStatus) == 4);
CHECK(PILOT_FEATURE_APPFW_MEMORY == 4 && PILOT_FEATURE_CP_MEMORY == 32);
CHECK(PILOT_STATUS_UNSUPPORTED == -7 && PILOT_STATUS_CONFLICT == -4);
CHECK(sizeof(PilotApi) == 88 && sizeof(PilotCpMemApi) == 48);
OFFSET(PilotApi, abi_version, 0); OFFSET(PilotApi, struct_size, 4);
OFFSET(PilotApi, feature_flags, 8); OFFSET(PilotApi, reserved, 12);
OFFSET(PilotApi, time_utc, 16); OFFSET(PilotApi, memory_read, 24);
OFFSET(PilotApi, memory_patch, 32); OFFSET(PilotApi, get_module_dir, 40);
OFFSET(PilotApi, file, 48); OFFSET(PilotApi, log, 56); OFFSET(PilotApi, mlog, 64);
OFFSET(PilotApi, cp_mem, 72); OFFSET(PilotApi, version_string, 80);
OFFSET(PilotCpMemApi, struct_size, 0); OFFSET(PilotCpMemApi, reserved, 4);
OFFSET(PilotCpMemApi, read, 8); OFFSET(PilotCpMemApi, write, 16);
OFFSET(PilotCpMemApi, patch, 24); OFFSET(PilotCpMemApi, write_async, 32);
OFFSET(PilotCpMemApi, patch_async, 40);
PILOT_DECLARE_MODULE_MODEL();
#ifndef PILOT_REFERENCE_LAYOUT_ONLY
#include "pilot_mod_util.h"
#include <assert.h>
#include <string.h>

int main(void)
{
    PilotCpMemApi cp = {.struct_size = sizeof(cp)};
    PilotApi api = {.abi_version = PILOT_ABI_VERSION, .struct_size = sizeof(api), .cp_mem = &cp};
    assert(strcmp(pilot_module_model_a9m3, "a9m3") == 0);
    assert(!pm_has_appfw_memory(NULL) && !pm_has_cp_async(NULL));
    assert(!pm_has_appfw_memory(&api) && !pm_has_cp_memory(&api));
    api.feature_flags = PILOT_FEATURE_APPFW_MEMORY | PILOT_FEATURE_CP_MEMORY;
    assert(!pm_has_appfw_memory(&api) && !pm_has_cp_async(&api));
    cp.struct_size = 8;
    assert(!pm_has_cp_memory(&api));
    api.struct_size = 16;
    assert(!pm_has_appfw_memory(&api) && !pm_has_cp_memory(&api));
    return 0;
}
#endif
