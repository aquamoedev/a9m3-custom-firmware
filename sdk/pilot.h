#ifndef A9M3_PILOT_H
#define A9M3_PILOT_H

/* Module-facing ABI v2 declarations. This header does not supply a camera runtime. */
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(PILOT_MODEL_A7C2) || defined(PILOT_MODEL_A6700)
#error "This SDK targets ILCE-9M3 only"
#endif
#define PILOT_MODEL_ID "a9m3"
#define PILOT_ABI_VERSION 2u
#define PILOT_MODULE_INIT_SYMBOL "pilot_module_init"
#define PILOT_MODULE_MODEL_SYMBOL "pilot_module_model_a9m3"
#define PILOT_CP_MEM_TRANSFER_MAX 4096u
#ifdef __cplusplus
#define PILOT_MODEL_LINKAGE extern "C"
#else
#define PILOT_MODEL_LINKAGE
#endif
#define PILOT_DECLARE_MODULE_MODEL() \
    PILOT_MODEL_LINKAGE __attribute__((visibility("default"), used)) \
    const char pilot_module_model_a9m3[] = PILOT_MODEL_ID

typedef int32_t PilotStatus;
enum {
    PILOT_STATUS_OK = 0, PILOT_STATUS_DISABLED = -1, PILOT_STATUS_INVALID_ARGUMENT = -2,
    PILOT_STATUS_RANGE = -3, PILOT_STATUS_CONFLICT = -4, PILOT_STATUS_IO = -5,
    PILOT_STATUS_SYSTEM = -6, PILOT_STATUS_UNSUPPORTED = -7, PILOT_STATUS_NOT_FOUND = -8
};
enum {
    PILOT_FEATURE_LOG = 1u << 0, PILOT_FEATURE_TIME_UTC = 1u << 1,
    PILOT_FEATURE_APPFW_MEMORY = 1u << 2, PILOT_FEATURE_MODULE_DIR = 1u << 3,
    PILOT_FEATURE_MODULE_FILES = 1u << 4, PILOT_FEATURE_CP_MEMORY = 1u << 5,
    PILOT_FEATURE_CP_RECORD = 1u << 6, PILOT_FEATURE_CP_RECORD_ASYNC = 1u << 7,
    PILOT_FEATURE_CP_RECORD_V2 = 1u << 8,
    PILOT_FEATURE_CP_DATA_WRITE = 1u << 9, PILOT_FEATURE_CP_CODE_WRITE = 1u << 10
};
/* Logical key, never a bus address. With CP_RECORD_V2, use KEY + byte offset
 * within one volatile 4096-byte record. Older builds support only a 1024-byte
 * prefix at KEY. Check CP_RECORD_ASYNC separately. */
#define PILOT_CP_RECORD_KEY UINT64_C(0x50494c4f54000001)
#define PILOT_CP_RECORD_BYTES 4096u

typedef struct PilotFileApi PilotFileApi;
typedef struct PilotLogApi { PilotStatus (*print)(const char *); } PilotLogApi;
typedef struct PilotModuleLogApi PilotModuleLogApi;
struct PilotModuleLogApi {
    void *context;
    PilotStatus (*print)(const PilotModuleLogApi *, const char *);
};
struct PilotFileApi {
    uint32_t struct_size;
    void *context;
    PilotStatus (*read)(const PilotFileApi *, const char *, char *, size_t);
    PilotStatus (*write)(const PilotFileApi *, const char *, const char *);
    PilotStatus (*append)(const PilotFileApi *, const char *, const char *);
    PilotStatus (*read_bytes)(const PilotFileApi *, const char *, void *, size_t, size_t *);
    PilotStatus (*write_bytes)(const PilotFileApi *, const char *, const void *, size_t);
    PilotStatus (*append_bytes)(const PilotFileApi *, const char *, const void *, size_t);
};

typedef void (*PilotCpMemCallback)(PilotStatus status, void *user_data);
typedef struct PilotCpMemApi {
    uint32_t struct_size, reserved;
    PilotStatus (*read)(uint64_t, void *, size_t);
    PilotStatus (*write)(uint64_t, const void *, size_t);
    PilotStatus (*patch)(uint64_t, const void *, const void *, size_t);
    PilotStatus (*write_async)(uint64_t, const void *, size_t, PilotCpMemCallback, void *);
    PilotStatus (*patch_async)(uint64_t, const void *, const void *, size_t, PilotCpMemCallback, void *);
} PilotCpMemApi;

typedef struct PilotApi {
    uint32_t abi_version, struct_size, feature_flags, reserved;
    PilotStatus (*time_utc)(char *, size_t);
    PilotStatus (*memory_read)(uintptr_t, void *, size_t);
    PilotStatus (*memory_patch)(uintptr_t, const void *, const void *, size_t);
    PilotStatus (*get_module_dir)(const char *, char *, size_t);
    const PilotFileApi *file;
    const PilotLogApi *log;
    const PilotModuleLogApi *mlog;
    const PilotCpMemApi *cp_mem;
    const char *version_string;
} PilotApi;
typedef PilotStatus (*PilotModuleInit)(const PilotApi *);

#ifdef __cplusplus
}
#endif
#endif
