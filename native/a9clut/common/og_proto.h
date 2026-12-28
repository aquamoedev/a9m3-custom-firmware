#ifndef A9OG_PROTO_H
#define A9OG_PROTO_H

#include <stdint.h>
#include <stddef.h>

/* ============================================================================
 * Sony ILCE-9M3 (4.00) Movie-Mode Open Gate RPC v1/v2 Wire Contract
 *
 * Transport: Sony OSAL MQ 0x90030001 (AP src 0x80020002), msg_type = 5 (req)
 *            / 1 (reply), api_id = 0x41F1 (distinct from a9clut 0x41F0 and
 *            Pilot UIPC v4 cmd 0x7E; outside Sony 0x4000..0x4182 table).
 * Volatility: Pure RAM state, reset to A9OG_MODE_OFF on every CP boot.
 *             Zero writes to NVRAM / Backup IDs / 16 saved RAM blocks.
 * ============================================================================ */

#define A9OG_IPC_MQ_ID          0x90030001u
#define A9OG_IPC_AP_SRC_ID      0x80020002u
#define A9OG_IPC_API_ID         0x41F1u
#define A9OG_RPC_MAGIC          0x31474F41u /* ASCII "AOG1" LE */
#define A9OG_RPC_PROTO_VER      1u
#define A9OG_RPC_PROTO_VER_V2   2u

/* Movie-mode Open Gate specification */
enum a9og_mode {
    A9OG_MODE_OFF    = 0u, /* Stock 16:9 (3840x2160) */
    A9OG_MODE_4K32   = 1u, /* 4K 3:2 Open Gate (3840x2560) */
    A9OG_MODE_57K32  = 2u  /* Reserved */
};

/* CP Start-Set mode codes verified in ILCE-9M3 fw 4.00 */
#define A9OG_SS_CODE_6F_24P     0x6Fu /* struct 0xfcc0c0 (0x8c0 24p & 0x820 25/30/50p) */
#define A9OG_SS_CODE_70_50_60P  0x70u /* struct 0xfcc0d0 (0x7e2 NTSC 59.94p OG) */

/* Drive mode IDs verified on ILCE-9M3 4.00 silicon */
#define A9OG_DRIVE_NONE         0x0000u
#define A9OG_DRIVE_4K_24P       0x08C0u /* 23.98p via MOVIE_OBJ_6F */
#define A9OG_DRIVE_4K_30P_25P   0x0820u /* 25p / 29.97p / PAL 50p via MOVIE_OBJ_6F */
#define A9OG_DRIVE_4K_60P_OG    0x07E2u /* NTSC 59.94p OG via MOVIE_OBJ_70 + Scalar OB */
#define A9OG_DRIVE_4K_60P_50P   0x07E0u /* Legacy alias */

/* OG RPC opcodes (msg[1]) */
enum a9og_rpc_op {
    A9OG_OP_PREPARE    = 0x70u, /* v1: validate epoch/gen/tuple and stage desired mode */
    A9OG_OP_COMMIT     = 0x71u, /* v1: atomically publish staged mode */
    A9OG_OP_RESTORE    = 0x72u, /* v1/v2: immediately restore CP to stock 16:9 */
    A9OG_OP_STATUS     = 0x73u, /* v1/v2: read-only snapshot of volatile CP OG state */
    A9OG_OP_SET_CONFIG = 0x74u  /* v2: atomic 1-RTT switch (flags = selected_drive) */
};

/* v1 request flags (on v2 A9OG_OP_SET_CONFIG, flags carries selected_drive) */
#define A9OG_FLAG_NONE            0u
#define A9OG_FLAG_ENABLE_70_SLOT  (1u << 0)
#define A9OG_FLAG_MANUAL_FOCUS    (1u << 1)

/* CP volatile FSM states */
enum a9og_cp_fsm_state {
    A9OG_CP_OFF    = 0u,
    A9OG_CP_ARMED  = 1u,
    A9OG_CP_ACTIVE = 2u,
    A9OG_CP_FAULT  = 3u
};

/* RPC status codes (0 = OK) */
enum a9og_rpc_status {
    A9OG_ST_OK          =  0,
    A9OG_ST_BAD_ARG     = -1,
    A9OG_ST_BUSY        = -2,
    A9OG_ST_EPOCH       = -3,
    A9OG_ST_STATE       = -4,
    A9OG_ST_UNSUPPORTED = -5,
    A9OG_ST_NOT_READY   = -6
};

/* Fixed 32-byte AP -> CP request packet (v1 & v2 wire-compatible) */
typedef struct __attribute__((packed)) {
    uint8_t  msg_type;       /* +0x00: 5 (standard CP set-param class) */
    uint8_t  op;             /* +0x01: enum a9og_rpc_op (0x70..0x74) */
    uint16_t api_id;         /* +0x02: A9OG_IPC_API_ID (0x41F1) */
    uint32_t magic;          /* +0x04: A9OG_RPC_MAGIC ("AOG1") */
    uint32_t seq;            /* +0x08: monotonic AP request sequence */
    uint16_t boot_epoch;     /* +0x0C: expected CP boot epoch (0 = wildcard on STATUS/RESTORE/SET_CONFIG) */
    uint16_t flags;          /* +0x0E: v1 A9OG_FLAG_*; v2 SET_CONFIG: selected_drive (0/0x8C0/0x820/0x7E2) */
    uint32_t expected_gen;   /* +0x10: expected CP generation (v1 PREPARE/COMMIT; 0 = ignore on v2 SET_CONFIG) */
    uint32_t session_id;     /* +0x14: AP movie session correlation ID (nonzero when enabling OG) */
    uint16_t width;          /* +0x18: 3840 (or 0 on OFF/STATUS/RESTORE) */
    uint16_t height;         /* +0x1A: 2560 (or 2160/0 on OFF) */
    uint8_t  mode;           /* +0x1C: enum a9og_mode (0=OFF, 1=4K32) */
    uint8_t  ss_profile;     /* +0x1D: A9OG_SS_CODE_6F_24P (0x6F) or A9OG_SS_CODE_70_50_60P (0x70) */
    uint8_t  proto_ver;      /* +0x1E: 1 or 2 */
    uint8_t  reserved;       /* +0x1F: 0 */
} a9og_rpc_req;

_Static_assert(sizeof(a9og_rpc_req) == 32u, "OG RPC request must be 32 bytes");

/* Fixed 32-byte CP -> AP reply packet (v1 & v2 wire-compatible) */
typedef struct __attribute__((packed)) {
    uint8_t  msg_type;       /* +0x00: 1 (standard CP reply class) */
    uint8_t  op;             /* +0x01: echoed opcode */
    uint16_t api_id;         /* +0x02: A9OG_IPC_API_ID (0x41F1) */
    uint32_t magic;          /* +0x04: A9OG_RPC_MAGIC ("AOG1") */
    uint32_t seq;            /* +0x08: echoed request sequence */
    int32_t  status;         /* +0x0C: enum a9og_rpc_status */
    uint32_t generation;     /* +0x10: current CP OG generation */
    uint16_t boot_epoch;     /* +0x14: current CP boot epoch */
    uint16_t last_drive;     /* +0x16: last drive mode seen at 0x323800 (or selected_drive) */
    uint8_t  effective_mode; /* +0x18: mode currently latched by Movie entry */
    uint8_t  committed_mode; /* +0x19: mode committed for next Movie entry */
    uint8_t  cp_state;       /* +0x1A: enum a9og_cp_fsm_state */
    uint8_t  slot70_ready;   /* +0x1B: 1 (0x7E2 / MOVIE_OBJ_70 silicon-verified!) */
    uint32_t redirect_hits;  /* +0x1C: Start-Set redirect counter (diagnostics) */
} a9og_rpc_reply;

_Static_assert(sizeof(a9og_rpc_reply) == 32u, "OG RPC reply must be 32 bytes");

/* Shared 64-byte libmpr.so runtime seqlock record placed at mpr_base + 0x00459980 */
#define A9OG_MPR_CTRL_OFF    0x00459980u
#define A9OG_MPR_SET_OFF     0x000F20ECu /* _ZN3mpr16SetMovieRecParamERKNS_13movieRecParamE */
#define A9OG_MPR_VPC_OFF     0x002CE3D8u /* _ZN3mpr16g_videoParamCombE */
#define A9OG_MPR_HOOK0_OFF   0x000D2390u
#define A9OG_MPR_HOOK0_PATCH 0x14084A94u /* b 0x002E4DE0 */

typedef struct {
    uint32_t seq;        /* +0x00: 0=off, odd=updating, even!=0=active */
    uint32_t magic;      /* +0x04: A9OG_RPC_MAGIC ("AOG1") */
    uint32_t vpc;        /* +0x08: VideoParamComb index in {0, 2, 5, 7, 9} */
    uint32_t quality;    /* +0x0C: mpr derived quality (e.g. 22, 23, ...) */
    uint32_t frame;      /* +0x10: mpr_fr in {0, 2, 3, 5, 7} */
    uint32_t og_height;  /* +0x14: 2560 */
    uint32_t og_width;   /* +0x18: 3840 */
    uint32_t session_id; /* +0x1C: correlation session */
    uint32_t reserved[8];
} a9og_mpr_ctrl_t;

_Static_assert(sizeof(a9og_mpr_ctrl_t) == 64u, "libmpr seqlock control block must be 64 bytes");

#endif /* A9OG_PROTO_H */
