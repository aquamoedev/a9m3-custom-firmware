#ifndef A9CLUT_PROTO_H
#define A9CLUT_PROTO_H

#include <stdint.h>
#include <stddef.h>

/* ============================================================================
 * AP <-> CP Custom LUT RPC Protocol & Compiled P3 Envelope Wire Contract
 * Transport: Sony OSAL MQ 0x90030001, msg[0]=5 (req) / 1 (ack), api_id=0x41F0
 * ============================================================================ */

#define A9CLUT_IPC_API_ID           0x41F0u
#define A9CLUT_RPC_MAGIC            0x41394C54u /* Little-endian wire bytes: 54 4c 39 41 */
#define A9CLUT_RPC_PROTO_VER        2u
#define A9CLUT_RPC_CHUNK_MAX        1024u       /* Safe inside OSAL MQ frame */

/* Compiled P3 Envelope Header (128 bytes) + Payload:
 *   [0..127]     (128 B):  a9clut_p3_header
 *   [128..4771]  (4644 B): photo branch (48 CC1 + 576 Block13 + 7*572 Gamma + 16 defaults)
 *   [4772..5967] (1196 B): live branch  (48 CC1 + 576 Block13 + 1*572 Gamma)
 *   [5968..8397] (2430 B): optional 405-grid (1215 photo i8 + 1215 live i8)
 * Total: 5968 bytes (grid disabled) or 8398 bytes (grid custom).
 */
#define A9CLUT_P3_MAGIC             0x33504C43u /* "CLP3" */
#define A9CLUT_P3_HDR_BYTES         128u
#define A9CLUT_P3_PHOTO_OFF         128u
#define A9CLUT_P3_PHOTO_BYTES       4644u
#define A9CLUT_P3_LIVE_OFF          4772u
#define A9CLUT_P3_LIVE_BYTES        1196u
#define A9CLUT_P3_GRID_OFF          5968u
#define A9CLUT_P3_GRID_BRANCH_BYTES 1215u
#define A9CLUT_P3_GRID_BYTES        2430u
#define A9CLUT_P3_BASE_BYTES        5968u
#define A9CLUT_P3_FULL_BYTES        8398u

#define A9CLUT_P3_FLAG_HAS_GRID     (1u << 0)

/* Offsets inside photo/live branch payload */
#define A9CLUT_BR_CC1_OFF           0u    /* 48 B: 3 x 8 int16 (B, dA1, dA2) */
#define A9CLUT_BR_CC1_BYTES         48u
#define A9CLUT_BR_BLK13_OFF         48u   /* 576 B: 3 x 16 x 6 int16 */
#define A9CLUT_BR_BLK13_BYTES       576u
#define A9CLUT_BR_GAMMA_OFF         624u  /* photo: 7*572=4004 B; live: 1*572=572 B */
#define A9CLUT_BR_GAMMA_REC_BYTES   572u
#define A9CLUT_BR_DEFAULTS_OFF      4628u /* photo only: 8 x int16 = 16 B */

typedef struct __attribute__((packed)) {
    uint32_t magic;                /* A9CLUT_P3_MAGIC */
    uint32_t engine_abi;           /* 0x00020000 */
    uint32_t flags;                /* bit0: has 405-grid */
    uint32_t total_bytes;          /* 5968 or 8398 */
    uint32_t photo_bytes;          /* 4644 */
    uint32_t live_bytes;           /* 1196 */
    uint32_t grid_bytes;           /* 0 or 2430 */
    uint32_t revision;             /* look revision (>= 1) */
    uint8_t  uuid[16];             /* 16-byte raw UUID */
    uint8_t  content_sha256[32];   /* runtime payload_sha256 */
    uint8_t  diagonal_domains[24]; /* 2 branches x 3 channels x (u16 lo, u16 hi) */
    uint32_t payload_crc32;        /* CRC-32 of envelope[128..total_bytes) */
    uint32_t header_crc32;         /* CRC-32 of envelope[0..108) */
    uint8_t  reserved[16];         /* zero */
} a9clut_p3_header;

_Static_assert(sizeof(a9clut_p3_header) == A9CLUT_P3_HDR_BYTES, "P3 header must be 128 bytes");

/* Record v2. PUT arg0 = expected generation, arg1 = frame bytes, arg2 = CRC32
 * of the entire replacement, arg3 = length:offset (two 16-bit integers),
 * reserved = progress within that replacement. GET arg0 = record offset. */
#define A9CLUT_RECORD_BYTES 4096u

/* RPC opcodes */
enum a9clut_rpc_op {
    A9CLUT_OP_PING        = 1u, /* Query CP readiness and active bank/marker/generation */
    A9CLUT_OP_BEGIN       = 2u, /* Reserve a bank via p6c_reserve() & start upload */
    A9CLUT_OP_WRITE       = 3u, /* Stream chunk [offset, len] into staging buffer */
    A9CLUT_OP_COMMIT      = 4u, /* Validate CRC, apply strength, materialize Gamma (+0x23C=2), p6c_publish() */
    /* Former op 5 selected by bank/generation alone. These repeat after a CP
     * restart. Never interpret an older, shorter request as a checked select. */
    A9CLUT_OP_OFF         = 6u, /* Disable custom LUT, release active reference, restore stock ST */
    A9CLUT_OP_ABORT       = 7u, /* Abort in-progress upload & p6c_abort() reserved bank */
    A9CLUT_OP_SET_PARAMS  = 8u, /* Reserved; not implemented */
    A9CLUT_OP_STATUS      = 9u, /* Same active selection snapshot as PING */
    A9CLUT_OP_SELECT      = 10u, /* Select only if bank, generation, content and strength still match */
    A9CLUT_OP_BUILD_ID    = 11u, /* Read-only: 16 ID bytes at reply +16, no body */
    /* Distinct opcodes: an old CP rejects the request before activation. */
    A9CLUT_OP_LIBRARY_COMMIT = 12u, /* COMMIT + library source, always activate */
    A9CLUT_OP_LIBRARY_SELECT = 13u, /* SELECT + library source */
    A9CLUT_OP_RECORD_GET = 14u, /* reply: version and up to 12 data bytes */
    /* 15 was v1 prefix-only PUT. A v1 peer must reject the new wire format. */
    A9CLUT_OP_RECORD_PUT = 16u  /* v2 conditional update of a private record slice */
};

/* RPC status codes (0 = OK) */
enum a9clut_rpc_status {
    A9CLUT_ST_OK          = 0,
    A9CLUT_ST_BAD_ARG     = -1,
    A9CLUT_ST_BUSY        = -2, /* All 63 banks busy / upload already active */
    A9CLUT_ST_STALE       = -3, /* Generation mismatch or bank reclaimed */
    A9CLUT_ST_CRC         = -4, /* Payload CRC mismatch */
    A9CLUT_ST_NO_MEM      = -5, /* CP heap pool exhausted */
    A9CLUT_ST_FORMAT      = -6, /* Invalid P3 envelope */
    A9CLUT_ST_STATE       = -7, /* Out-of-order RPC state */
    A9CLUT_ST_NOT_READY   = -8  /* CP engine not initialized */
};

/* Common 32-byte RPC request header. */
typedef struct __attribute__((packed)) {
    uint8_t  msg_type;      /* +0x00: 5 (standard CP set-param request class) */
    uint8_t  op;            /* +0x01: enum a9clut_rpc_op */
    uint16_t api_id;        /* +0x02: A9CLUT_IPC_API_ID (0x41F0) */
    uint32_t magic;         /* +0x04: A9CLUT_RPC_MAGIC */
    uint32_t seq;           /* +0x08: monotonic request sequence */
    uint32_t arg0;          /* +0x0C: op-specific (total_bytes / offset / bank) */
    uint32_t arg1;          /* +0x10: op-specific (chunk_len / strength / flags) */
    uint32_t arg2;          /* +0x14: op-specific (gen_lo / crc32 / slot) */
    uint32_t arg3;          /* +0x18: op-specific (gen_hi / reserved) */
    uint32_t reserved;      /* +0x1C: SELECT size or record PUT progress; otherwise 0 */
} a9clut_rpc_req_hdr;

_Static_assert(sizeof(a9clut_rpc_req_hdr) == 32, "RPC req header must be 32 bytes");

typedef struct __attribute__((packed)) {
    a9clut_rpc_req_hdr hdr; /* arg0: bank, arg1: strength, arg2/3: generation */
    uint8_t content_sha256[32];
} a9clut_rpc_select_req;
_Static_assert(sizeof(a9clut_rpc_select_req) == 64, "checked SELECT wire layout");

typedef struct __attribute__((packed)) {
    a9clut_rpc_req_hdr hdr;
    uint8_t data[A9CLUT_RPC_CHUNK_MAX];
} a9clut_rpc_write_req;

typedef struct __attribute__((packed)) {
    a9clut_rpc_req_hdr hdr;
    uint8_t  reserved_edits[16]; /* retained for wire layout; frame values live on AP */
    uint16_t strength;      /* 10..100 (percent) */
    uint16_t flags;         /* bit0: activate immediately */
    uint32_t expected_crc;  /* CRC-32 of staged envelope */
} a9clut_rpc_commit_req;
_Static_assert(sizeof(a9clut_rpc_commit_req) == 56, "commit wire layout");

#define A9CLUT_LIBRARY_SLOTS 16u
typedef struct {
    uint32_t slot, revision;
    uint8_t uuid[16];
} a9clut_library_source;
typedef struct {
    a9clut_rpc_commit_req table;
    a9clut_library_source source;
} a9clut_library_commit_req;
typedef struct {
    a9clut_rpc_select_req table;
    a9clut_library_source source;
} a9clut_library_select_req;
_Static_assert(sizeof(a9clut_library_commit_req)==80 && sizeof(a9clut_library_select_req)==88,
               "library activation wire layout");

/* Common 32-byte RPC reply to AP 0x80020002. Optional OSAL allocation. */
typedef struct __attribute__((packed)) {
    uint8_t  msg_type;      /* +0x00: 1 (standard CP reply class) */
    uint8_t  op;            /* +0x01: echoed opcode */
    uint16_t api_id;        /* +0x02: A9CLUT_IPC_API_ID (0x41F0) */
    uint32_t magic;         /* +0x04: A9CLUT_RPC_MAGIC */
    uint32_t seq;           /* +0x08: echoed sequence */
    int32_t  status;        /* +0x0C: enum a9clut_rpc_status */
    uint32_t bank;          /* +0x10: bank index (0..62) or 0xFFFFFFFF */
    uint32_t style_marker;  /* +0x14: marker in low byte; successful library
                             * activation alone returns its serial above bit 7 */
    uint32_t gen_lo;        /* +0x18: bank generation low 32 bits */
    uint32_t gen_hi;        /* +0x1C: bank generation high 32 bits */
} a9clut_rpc_reply;

_Static_assert(sizeof(a9clut_rpc_reply) == 32, "RPC reply must be 32 bytes");
_Static_assert(offsetof(a9clut_rpc_reply, bank) == 16, "build-ID reply payload offset");

#endif /* A9CLUT_PROTO_H */
