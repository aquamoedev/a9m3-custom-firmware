#ifndef A9OG_PROTO_H
#define A9OG_PROTO_H

#include <stdint.h>
#include <stddef.h>

/* ============================================================================
 * Sony ILCE-9M3 (4.00) Movie-Mode 3-State Open Gate RPC v1 Wire Contract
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

/* 3-state Movie-mode Open Gate specification */
enum a9og_mode {
    A9OG_MODE_OFF    = 0u, /* Stock 16:9 (3840x2160) */
    A9OG_MODE_4K32   = 1u, /* 4K 3:2 Open Gate (3840x2560) */
    A9OG_MODE_57K32  = 2u  /* 5.7K 3:2 Open Gate (5760x3840) */
};

/* CP Start-Set mode codes verified in ILCE-9M3 fw 4.00 */
#define A9OG_SS_CODE_6F_24P     0x6Fu /* struct 0xfcc0c0 (0x8c0 1:1 DFE) */
#define A9OG_SS_CODE_70_50_60P  0x70u /* struct 0xfcc0d0 (0x7e0 2/3 DFE, reserved) */

/* Drive mode IDs verified in ILCE-9M3 fw 4.00 */
#define A9OG_DRIVE_4K_24P       0x08C0u
#define A9OG_DRIVE_4K_30P_25P   0x0820u
#define A9OG_DRIVE_4K_60P_50P   0x07E0u

/* OG RPC v1 opcodes (msg[1]) */
enum a9og_rpc_op {
    A9OG_OP_PREPARE = 0x70u, /* Validate epoch/gen/tuple and stage desired mode */
    A9OG_OP_COMMIT  = 0x71u, /* Atomically publish staged mode for next Movie entry */
    A9OG_OP_RESTORE = 0x72u, /* Immediately return CP to stock 16:9 (A9OG_MODE_OFF) */
    A9OG_OP_STATUS  = 0x73u  /* Read-only snapshot of volatile CP OG state */
};

/* Request flags */
#define A9OG_FLAG_NONE            0u
#define A9OG_FLAG_ENABLE_70_SLOT  (1u << 0) /* Reserved opt-in for 0x70 (50p/59.94p) */
#define A9OG_FLAG_MANUAL_FOCUS    (1u << 1) /* Optional diagnostic MF mode */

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

/* Fixed 32-byte AP -> CP request packet */
typedef struct __attribute__((packed)) {
    uint8_t  msg_type;       /* +0x00: 5 (standard CP set-param class) */
    uint8_t  op;             /* +0x01: enum a9og_rpc_op (0x70..0x73) */
    uint16_t api_id;         /* +0x02: A9OG_IPC_API_ID (0x41F1) */
    uint32_t magic;          /* +0x04: A9OG_RPC_MAGIC ("AOG1") */
    uint32_t seq;            /* +0x08: monotonic AP request sequence */
    uint16_t boot_epoch;     /* +0x0C: expected CP boot epoch (0 on STATUS/RESTORE) */
    uint16_t flags;          /* +0x0E: A9OG_FLAG_* */
    uint32_t expected_gen;   /* +0x10: expected CP generation (PREPARE/COMMIT) */
    uint32_t session_id;     /* +0x14: AP movie session correlation ID */
    uint16_t width;          /* +0x18: 3840 or 5760 (0 on OFF/STATUS/RESTORE) */
    uint16_t height;         /* +0x1A: 2160, 2560, or 3840 */
    uint8_t  mode;           /* +0x1C: enum a9og_mode (0/1/2) */
    uint8_t  ss_profile;     /* +0x1D: A9OG_SS_CODE_6F_24P or A9OG_SS_CODE_70_50_60P */
    uint8_t  proto_ver;      /* +0x1E: A9OG_RPC_PROTO_VER (1) */
    uint8_t  reserved;       /* +0x1F: 0 */
} a9og_rpc_req;

_Static_assert(sizeof(a9og_rpc_req) == 32u, "OG RPC v1 request must be 32 bytes");

/* Fixed 32-byte CP -> AP reply packet */
typedef struct __attribute__((packed)) {
    uint8_t  msg_type;       /* +0x00: 1 (standard CP reply class) */
    uint8_t  op;             /* +0x01: echoed opcode */
    uint16_t api_id;         /* +0x02: A9OG_IPC_API_ID (0x41F1) */
    uint32_t magic;          /* +0x04: A9OG_RPC_MAGIC ("AOG1") */
    uint32_t seq;            /* +0x08: echoed request sequence */
    int32_t  status;         /* +0x0C: enum a9og_rpc_status */
    uint32_t generation;     /* +0x10: current CP OG generation */
    uint16_t boot_epoch;     /* +0x14: current CP boot epoch */
    uint16_t last_drive;     /* +0x16: last drive mode seen at 0x323800 */
    uint8_t  effective_mode; /* +0x18: mode currently latched by Movie entry */
    uint8_t  committed_mode; /* +0x19: mode committed for next Movie entry */
    uint8_t  cp_state;       /* +0x1A: enum a9og_cp_fsm_state */
    uint8_t  slot70_ready;   /* +0x1B: 0 until 0x70 (50p/60p) is hardware-qualified */
    uint32_t redirect_hits;  /* +0x1C: Start-Set redirect counter (diagnostics) */
} a9og_rpc_reply;

_Static_assert(sizeof(a9og_rpc_reply) == 32u, "OG RPC v1 reply must be 32 bytes");

#endif /* A9OG_PROTO_H */
