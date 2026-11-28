#include "p4_json.h"
#include "a9clut_proto.h"
#include "cache_common.h"
#include <stddef.h>
#include <stdint.h>

/* ============================================================================
 * Freestanding C11 camera-look v2 JSON Compiler (Zero libc, zero heap, zero globals)
 * Byte-for-byte compatible with sony-a7m4-custom-firmware look_v2.py & FORMAT.md.
 * ============================================================================ */

/* ---------- Minimal freestanding helpers ---------- */
static void mem_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = 0;
}
static void mem_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
}
static int mem_eq(const void *a, const void *b, size_t n) {
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    while (n--) if (*x++ != *y++) return 0;
    return 1;
}
static size_t cstr_len(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}
static int str_eq_lit(const char *s, uint32_t slen, const char *lit) {
    uint32_t llen = (uint32_t)cstr_len(lit);
    return slen == llen && mem_eq(s, lit, slen);
}
static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}
static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static int16_t rd_le16s(const uint8_t *p) {
    return (int16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/* ---------- Incremental SHA-256 (FIPS 180-4) ---------- */
typedef struct {
    uint32_t h[8];
    uint64_t bits;
    uint8_t  buf[64];
    uint32_t len;
} sha256_ctx;

static const uint32_t SHA_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_block(sha256_ctx *ctx, const uint8_t b[64]) {
    uint32_t w[64];
    for (unsigned i = 0; i < 16; i++) {
        w[i] = ((uint32_t)b[i*4] << 24) | ((uint32_t)b[i*4+1] << 16) |
               ((uint32_t)b[i*4+2] << 8) | (uint32_t)b[i*4+3];
    }
    for (unsigned i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=ctx->h[0], bb=ctx->h[1], c=ctx->h[2], d=ctx->h[3];
    uint32_t e=ctx->h[4], f=ctx->h[5], g=ctx->h[6], h=ctx->h[7];
    for (unsigned i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = bb; bb = a; a = t1 + t2;
    }
    ctx->h[0]+=a; ctx->h[1]+=bb; ctx->h[2]+=c; ctx->h[3]+=d;
    ctx->h[4]+=e; ctx->h[5]+=f; ctx->h[6]+=g; ctx->h[7]+=h;
}

static void sha256_init(sha256_ctx *ctx) {
    ctx->h[0]=0x6a09e667u; ctx->h[1]=0xbb67ae85u; ctx->h[2]=0x3c6ef372u; ctx->h[3]=0xa54ff53au;
    ctx->h[4]=0x510e527fu; ctx->h[5]=0x9b05688cu; ctx->h[6]=0x1f83d9abu; ctx->h[7]=0x5be0cd19u;
    ctx->bits = 0;
    ctx->len = 0;
}

static void sha256_update(sha256_ctx *ctx, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    ctx->bits += (uint64_t)n * 8u;
    if (ctx->len) {
        size_t take = 64u - ctx->len;
        if (take > n) take = n;
        mem_copy(ctx->buf + ctx->len, p, take);
        ctx->len += (uint32_t)take;
        p += take;
        n -= take;
        if (ctx->len == 64u) {
            sha256_block(ctx, ctx->buf);
            ctx->len = 0;
        }
    }
    while (n >= 64u) {
        sha256_block(ctx, p);
        p += 64u;
        n -= 64u;
    }
    if (n) {
        mem_copy(ctx->buf, p, n);
        ctx->len = (uint32_t)n;
    }
}

static void sha256_str(sha256_ctx *ctx, const char *s) {
    sha256_update(ctx, s, cstr_len(s));
}

static void sha256_int(sha256_ctx *ctx, int64_t v) {
    char tmp[32];
    uint32_t n = 0;
    uint64_t u;
    if (v < 0) {
        sha256_update(ctx, "-", 1);
        u = (uint64_t)(-(v + 1)) + 1u;
    } else {
        u = (uint64_t)v;
    }
    do {
        tmp[n++] = (char)('0' + (u % 10u));
        u /= 10u;
    } while (u);
    while (n--) sha256_update(ctx, &tmp[n], 1);
}

static void sha256_json_string(sha256_ctx *ctx, const char *s, uint32_t len) {
    sha256_update(ctx, "\"", 1);
    for (uint32_t i = 0; i < len; i++) {
        uint8_t ch = (uint8_t)s[i];
        if (ch == '"') sha256_update(ctx, "\\\"", 2);
        else if (ch == '\\') sha256_update(ctx, "\\\\", 2);
        else if (ch == '\b') sha256_update(ctx, "\\b", 2);
        else if (ch == '\f') sha256_update(ctx, "\\f", 2);
        else if (ch == '\n') sha256_update(ctx, "\\n", 2);
        else if (ch == '\r') sha256_update(ctx, "\\r", 2);
        else if (ch == '\t') sha256_update(ctx, "\\t", 2);
        else if (ch < 0x20u) {
            static const char hx[] = "0123456789abcdef";
            char esc[6] = { '\\', 'u', '0', '0', hx[ch >> 4], hx[ch & 0xfu] };
            sha256_update(ctx, esc, 6);
        } else {
            sha256_update(ctx, &ch, 1);
        }
    }
    sha256_update(ctx, "\"", 1);
}

static void sha256_final(sha256_ctx *ctx, uint8_t out[32]) {
    uint8_t pad = 0x80u;
    uint64_t bits = ctx->bits;
    sha256_update(ctx, &pad, 1);
    while (ctx->len != 56u) {
        uint8_t z = 0;
        sha256_update(ctx, &z, 1);
    }
    uint8_t lenb[8];
    for (unsigned i = 0; i < 8; i++) lenb[i] = (uint8_t)(bits >> (56u - i*8u));
    sha256_update(ctx, lenb, 8);
    for (unsigned i = 0; i < 8; i++) {
        out[i*4+0] = (uint8_t)(ctx->h[i] >> 24);
        out[i*4+1] = (uint8_t)(ctx->h[i] >> 16);
        out[i*4+2] = (uint8_t)(ctx->h[i] >> 8);
        out[i*4+3] = (uint8_t)(ctx->h[i]);
    }
}

void p4_json_sha256(const uint8_t *input, uint32_t bytes, uint8_t output[32]) {
    sha256_ctx ctx;
    sha256_init(&ctx);
    if (input && bytes) sha256_update(&ctx, input, bytes);
    sha256_final(&ctx, output);
}

/* ---------- Strict UTF-8 & Text Policy Validator ---------- */
static int validate_utf8_bytes(const uint8_t *p, uint32_t n) {
    uint32_t i = 0;
    while (i < n) {
        uint8_t c0 = p[i];
        if (c0 < 0x80u) {
            i++;
        } else if ((c0 & 0xE0u) == 0xC0u) {
            if (i + 1u >= n) return 0;
            uint8_t c1 = p[i+1];
            if ((c1 & 0xC0u) != 0x80u) return 0;
            uint32_t cp = ((uint32_t)(c0 & 0x1Fu) << 6) | (c1 & 0x3Fu);
            if (cp < 0x80u) return 0;
            i += 2u;
        } else if ((c0 & 0xF0u) == 0xE0u) {
            if (i + 2u >= n) return 0;
            uint8_t c1 = p[i+1], c2 = p[i+2];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u) return 0;
            uint32_t cp = ((uint32_t)(c0 & 0x0Fu) << 12) | ((uint32_t)(c1 & 0x3Fu) << 6) | (c2 & 0x3Fu);
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) return 0;
            i += 3u;
        } else if ((c0 & 0xF8u) == 0xF0u) {
            if (i + 3u >= n) return 0;
            uint8_t c1 = p[i+1], c2 = p[i+2], c3 = p[i+3];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) return 0;
            uint32_t cp = ((uint32_t)(c0 & 0x07u) << 18) | ((uint32_t)(c1 & 0x3Fu) << 12) |
                          ((uint32_t)(c2 & 0x3Fu) << 6) | (c3 & 0x3Fu);
            if (cp < 0x10000u || cp > 0x10FFFFu) return 0;
            i += 4u;
        } else {
            return 0;
        }
    }
    return 1;
}

/* Check UTF-8 text limits and forbid control chars (<32 except \n/\t when multiline, and 127..159). */
static int validate_text_policy(const uint8_t *p, uint32_t n, uint32_t max_bytes, int multiline, int require_nonblank) {
    if (n > max_bytes) return 0;
    if (!validate_utf8_bytes(p, n)) return 0;
    int has_nonblank = 0;
    uint32_t i = 0;
    while (i < n) {
        uint32_t cp;
        uint8_t c0 = p[i];
        if (c0 < 0x80u) {
            cp = c0; i += 1u;
        } else if ((c0 & 0xE0u) == 0xC0u) {
            cp = ((uint32_t)(c0 & 0x1Fu) << 6) | (p[i+1] & 0x3Fu); i += 2u;
        } else if ((c0 & 0xF0u) == 0xE0u) {
            cp = ((uint32_t)(c0 & 0x0Fu) << 12) | ((uint32_t)(p[i+1] & 0x3Fu) << 6) | (p[i+2] & 0x3Fu); i += 3u;
        } else {
            cp = ((uint32_t)(c0 & 0x07u) << 18) | ((uint32_t)(p[i+1] & 0x3Fu) << 12) |
                 ((uint32_t)(p[i+2] & 0x3Fu) << 6) | (p[i+3] & 0x3Fu); i += 4u;
        }
        if (cp < 32u) {
            if (!(multiline && (cp == '\n' || cp == '\t'))) return 0;
        } else if (cp >= 127u && cp <= 159u) {
            return 0;
        }
        if (cp != ' ' && cp != '\t' && cp != '\n' && cp != '\r') has_nonblank = 1;
    }
    if (require_nonblank && !has_nonblank) return 0;
    return 1;
}

/* ---------- Approved Gamma Profiles (photo_profiles.json + LIVE_PROFILE) ---------- */
typedef struct {
    uint8_t  ctx_lo;
    uint8_t  ctx_hi;
    uint32_t y_last;
    uint8_t  meta20[20]; /* bytes 0x210..0x223; bytes 0x224..0x23B are all zero */
} approved_gamma_profile;

static const approved_gamma_profile PHOTO_PROFILES[4] = {
    { 0, 5, 130944u, { 0,0,0,0, 0,0,0,0, 0x10,0x00,0x01,0x30, 0x03,0,0,0, 0x80,0xff,0x01,0x00 } }, /* FL2 photo ctx0..5 */
    { 6, 6, 130944u, { 0,0,0,0, 0,0,0,0, 0x10,0x00,0x01,0x30, 0x06,0,0,0, 0x80,0xff,0x01,0x00 } }, /* FL2 photo ctx6    */
    { 0, 5, 130945u, { 0,0,0,0, 0,0,0,0, 0x10,0x00,0x01,0x31, 0x03,0,0,0, 0x81,0xff,0x01,0x00 } }, /* FL3 photo ctx0..5 */
    { 6, 6, 130945u, { 0,0,0,0, 0,0,0,0, 0x10,0x00,0x01,0x31, 0x06,0,0,0, 0x81,0xff,0x01,0x00 } }, /* FL3 photo ctx6    */
};

static const approved_gamma_profile LIVE_PROFILE_SPEC = {
    6, 6, 122844u, { 0,0,0,0, 0,0,0,0, 0x10,0x00,0x01,0x32, 0x06,0,0,0, 0xdc,0xdf,0x01,0x00 }     /* FL2 live ctx6 */
};

static int validate_gamma_record(const uint8_t rec[572], uint32_t ctx, int is_live) {
    static const uint32_t WIDTHS[12] = { 32,32,64,128,256,512,1024,2048,4096,8192,16384,32768 };
    static const uint32_t STARTS[12] = { 0,32,64,128,256,512,1024,2048,4096,8192,16384,32768 };

    /* 1. Validate divisions[12] at +0x204..+0x20F */
    uint32_t total_intervals = 0;
    uint32_t prev_x = 0;
    for (uint32_t s = 0; s < 12u; s++) {
        uint8_t n = rec[0x204u + s];
        if (n > 15u) return 0;
        uint32_t cnt = 1u << n;
        uint32_t step = WIDTHS[s] >> n;
        if (step == 0u) return 0;
        total_intervals += cnt;
        for (uint32_t k = 1u; k <= cnt; k++) {
            uint32_t x = STARTS[s] + step * k;
            if (x > 65535u) x = 65535u;
            if (x <= prev_x) return 0;
            prev_x = x;
        }
    }
    if (total_intervals != 128u || prev_x != 65535u) return 0;

    /* 2. Validate 44-byte metadata at +0x210..+0x23B */
    const uint8_t *meta = rec + 0x210u;
    for (uint32_t i = 20u; i < 44u; i++) {
        if (meta[i] != 0u) return 0;
    }
    uint32_t expected_y_last = 0;
    int matched = 0;
    if (is_live) {
        if (ctx == 6u && mem_eq(meta, LIVE_PROFILE_SPEC.meta20, 20)) {
            expected_y_last = LIVE_PROFILE_SPEC.y_last;
            matched = 1;
        }
    } else {
        for (uint32_t p = 0; p < 4u; p++) {
            if (ctx >= PHOTO_PROFILES[p].ctx_lo && ctx <= PHOTO_PROFILES[p].ctx_hi &&
                mem_eq(meta, PHOTO_PROFILES[p].meta20, 20)) {
                expected_y_last = PHOTO_PROFILES[p].y_last;
                matched = 1;
                break;
            }
        }
    }
    if (!matched) return 0;

    /* 3. Validate 129 monotone unsigned 18-bit y values & endpoints */
    uint32_t prev_y = 0;
    for (uint32_t i = 0; i < 129u; i++) {
        uint32_t y = rd_le32(rec + i * 4u);
        if (y > 0x3FFFFu) return 0;
        if (i == 0u && y != 0u) return 0;
        if (i > 0u && y < prev_y) return 0;
        if (i == 128u && y != expected_y_last) return 0;
        prev_y = y;
    }
    return 1;
}

/* ---------- Parser State inside Caller Workspace ---------- */
#define P4J_MAX_DEPTH   16u
#define P4J_MAX_TOKENS  65536u

typedef struct {
    p4_json_result res;
    /* Parser cursor */
    const uint8_t *buf;
    uint32_t       len;
    uint32_t       pos;
    uint32_t       depth;
    uint32_t       tokens;
    /* Parsed root scalar fields */
    uint32_t       root_mask;
    uint32_t       draft_val;
    uint32_t       req_caps_mask;
    uint32_t       req_caps_count;
    char           id_str[40];
    uint32_t       id_len;
    uint8_t        expected_sha[32];
    int16_t        defaults[8];
    uint32_t       defaults_mask;
    uint32_t       params_mask;
    int32_t        diag_lo[2][3];
    int32_t        diag_hi[2][3];
    /* Reusable decoded string scratch (max 1024 B description + NUL) */
    char           strbuf[1032];
} p4j_ws;

_Static_assert(sizeof(p4j_ws) <= P4_JSON_WORKSPACE_BYTES - 16u, "p4j_ws must fit inside P4_JSON_WORKSPACE_BYTES");

static void skip_ws(p4j_ws *w) {
    while (w->pos < w->len) {
        uint8_t c = w->buf[w->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') w->pos++;
        else break;
    }
}

static int hex_val(uint8_t c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static int hex_val_lower(uint8_t c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    return -1;
}

static int parse_hex4(p4j_ws *w, uint32_t *out) {
    if (w->pos + 4u > w->len) return 0;
    uint32_t v = 0;
    for (uint32_t i = 0; i < 4u; i++) {
        int h = hex_val(w->buf[w->pos + i]);
        if (h < 0) return 0;
        v = (v << 4) | (uint32_t)h;
    }
    w->pos += 4u;
    *out = v;
    return 1;
}

static int append_utf8(char *dst, uint32_t cap, uint32_t *out_len, uint32_t cp) {
    uint32_t n = *out_len;
    if (cp < 0x80u) {
        if (n + 1u > cap) return 0;
        dst[n] = (char)cp;
        *out_len = n + 1u;
    } else if (cp < 0x800u) {
        if (n + 2u > cap) return 0;
        dst[n]   = (char)(0xC0u | (cp >> 6));
        dst[n+1] = (char)(0x80u | (cp & 0x3Fu));
        *out_len = n + 2u;
    } else if (cp < 0x10000u) {
        if (n + 3u > cap) return 0;
        dst[n]   = (char)(0xE0u | (cp >> 12));
        dst[n+1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        dst[n+2] = (char)(0x80u | (cp & 0x3Fu));
        *out_len = n + 3u;
    } else if (cp <= 0x10FFFFu) {
        if (n + 4u > cap) return 0;
        dst[n]   = (char)(0xF0u | (cp >> 18));
        dst[n+1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        dst[n+2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        dst[n+3] = (char)(0x80u | (cp & 0x3Fu));
        *out_len = n + 4u;
    } else {
        return 0;
    }
    return 1;
}

/* Parse a JSON string into dst[0..cap-1] (+ NUL), or if dst == NULL just validate & count canonical bytes. */
static int32_t parse_string(p4j_ws *w, char *dst, uint32_t cap, uint32_t *out_len, uint32_t *canon_bytes) {
    skip_ws(w);
    if (w->pos >= w->len || w->buf[w->pos] != '"') return P4J_SYNTAX;
    if (++w->tokens > P4J_MAX_TOKENS) return P4J_COMPLEXITY;
    w->pos++;
    uint32_t n = 0;
    uint32_t cb = 2u; /* opening & closing quotes */
    while (w->pos < w->len) {
        uint8_t c = w->buf[w->pos++];
        if (c == '"') {
            if (dst) dst[n] = 0;
            if (out_len) *out_len = n;
            if (canon_bytes) *canon_bytes += cb;
            return P4J_OK;
        }
        if (c < 0x20u) return P4J_SYNTAX; /* unescaped control char illegal in JSON */
        if (c == '\\') {
            if (w->pos >= w->len) return P4J_SYNTAX;
            uint8_t e = w->buf[w->pos++];
            uint32_t cp;
            switch (e) {
                case '"':  cp = '"';  break;
                case '\\': cp = '\\'; break;
                case '/':  cp = '/';  break;
                case 'b':  cp = '\b'; break;
                case 'f':  cp = '\f'; break;
                case 'n':  cp = '\n'; break;
                case 'r':  cp = '\r'; break;
                case 't':  cp = '\t'; break;
                case 'u': {
                    uint32_t u1 = 0;
                    if (!parse_hex4(w, &u1)) return P4J_SYNTAX;
                    if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                        uint32_t u2 = 0;
                        if (w->pos + 2u > w->len || w->buf[w->pos] != '\\' || w->buf[w->pos+1] != 'u')
                            return P4J_UTF8;
                        w->pos += 2u;
                        if (!parse_hex4(w, &u2)) return P4J_SYNTAX;
                        if (u2 < 0xDC00u || u2 > 0xDFFFu) return P4J_UTF8;
                        cp = 0x10000u + (((u1 - 0xD800u) << 10) | (u2 - 0xDC00u));
                    } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                        return P4J_UTF8;
                    } else {
                        cp = u1;
                    }
                    break;
                }
                default: return P4J_SYNTAX;
            }
            if (cp == '"' || cp == '\\' || cp == '\b' || cp == '\f' || cp == '\n' || cp == '\r' || cp == '\t')
                cb += 2u;
            else if (cp < 0x20u) cb += 6u;
            else if (cp < 0x80u) cb += 1u;
            else if (cp < 0x800u) cb += 2u;
            else if (cp < 0x10000u) cb += 3u;
            else cb += 4u;

            if (dst) {
                if (!append_utf8(dst, cap, &n, cp)) return P4J_RANGE;
            } else {
                n += (cp < 0x80u) ? 1u : (cp < 0x800u ? 2u : (cp < 0x10000u ? 3u : 4u));
            }
        } else {
            if (dst) {
                if (n + 1u > cap) return P4J_RANGE;
                dst[n] = (char)c;
            }
            n++;
            cb++;
        }
    }
    return P4J_SYNTAX;
}

static int32_t parse_int64(p4j_ws *w, int64_t *out) {
    skip_ws(w);
    if (w->pos >= w->len) return P4J_SYNTAX;
    if (++w->tokens > P4J_MAX_TOKENS) return P4J_COMPLEXITY;
    int neg = 0;
    if (w->buf[w->pos] == '-') {
        neg = 1;
        w->pos++;
        if (w->pos >= w->len) return P4J_SYNTAX;
    }
    uint8_t first = w->buf[w->pos];
    if (first < '0' || first > '9') return P4J_SYNTAX;
    uint64_t acc = 0;
    if (first == '0') {
        w->pos++;
        if (w->pos < w->len) {
            uint8_t nx = w->buf[w->pos];
            if (nx >= '0' && nx <= '9') return P4J_SYNTAX; /* leading zero */
            if (nx == '.' || nx == 'e' || nx == 'E') return P4J_RANGE; /* float not integer */
        }
    } else {
        while (w->pos < w->len && w->buf[w->pos] >= '0' && w->buf[w->pos] <= '9') {
            uint32_t d = (uint32_t)(w->buf[w->pos++] - '0');
            if (acc > 0x7FFFFFFFFFFFFFFFULL / 10u) return P4J_RANGE;
            acc = acc * 10u + d;
        }
        if (w->pos < w->len && (w->buf[w->pos] == '.' || w->buf[w->pos] == 'e' || w->buf[w->pos] == 'E'))
            return P4J_RANGE;
    }
    if (neg) {
        if (acc > 0x8000000000000000ULL) return P4J_RANGE;
        *out = (acc == 0x8000000000000000ULL) ? (-9223372036854775807LL - 1LL) : -(int64_t)acc;
    } else {
        if (acc > 0x7FFFFFFFFFFFFFFFULL) return P4J_RANGE;
        *out = (int64_t)acc;
    }
    return P4J_OK;
}

static int32_t parse_int_range(p4j_ws *w, int64_t lo, int64_t hi, int64_t *out) {
    int64_t v = 0;
    int32_t rc = parse_int64(w, &v);
    if (rc) return rc;
    if (v < lo || v > hi) return P4J_RANGE;
    *out = v;
    return P4J_OK;
}

static int32_t parse_bool(p4j_ws *w, uint32_t *out) {
    skip_ws(w);
    if (++w->tokens > P4J_MAX_TOKENS) return P4J_COMPLEXITY;
    if (w->pos + 4u <= w->len && mem_eq(w->buf + w->pos, "true", 4)) {
        w->pos += 4u; *out = 1u; return P4J_OK;
    }
    if (w->pos + 5u <= w->len && mem_eq(w->buf + w->pos, "false", 5)) {
        w->pos += 5u; *out = 0u; return P4J_OK;
    }
    return P4J_SYNTAX;
}

static int32_t expect_ch(p4j_ws *w, uint8_t ch) {
    skip_ws(w);
    if (w->pos >= w->len || w->buf[w->pos] != ch) return P4J_SYNTAX;
    w->pos++;
    return P4J_OK;
}

/* Validate arbitrary JSON value inside `provenance`, enforcing depth<=16, no NaN/Inf,
 * and canonical serialized byte count <= 8192. Also rejects duplicate keys in objects up to 32 keys. */
static int32_t skip_provenance_value(p4j_ws *w, uint32_t *canon_bytes) {
    skip_ws(w);
    if (w->pos >= w->len) return P4J_SYNTAX;
    if (*canon_bytes > 8192u) return P4J_RANGE;
    uint8_t c = w->buf[w->pos];
    if (c == '"') {
        int32_t rc = parse_string(w, NULL, 0, NULL, canon_bytes);
        return rc ? rc : (*canon_bytes > 8192u ? P4J_RANGE : P4J_OK);
    }
    if (c == '{') {
        if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
        if (++w->tokens > P4J_MAX_TOKENS) return P4J_COMPLEXITY;
        w->pos++;
        *canon_bytes += 2u; /* {} */
        skip_ws(w);
        if (w->pos < w->len && w->buf[w->pos] == '}') {
            w->pos++; w->depth--; return P4J_OK;
        }
        uint32_t key_hashes[64];
        uint32_t key_cnt = 0;
        for (;;) {
            if (key_cnt > 0u) *canon_bytes += 1u; /* , */
            uint32_t kstart = w->pos;
            uint32_t klen = 0;
            int32_t rc = parse_string(w, w->strbuf, 1024u, &klen, canon_bytes);
            if (rc) return rc;
            (void)kstart;
            /* Duplicate key check via CRC32 hash of decoded key */
            uint32_t kh = ~cache_crc_update(~0u, w->strbuf, klen) ^ (klen * 0x9e3779b1u);
            for (uint32_t i = 0; i < key_cnt && i < 64u; i++) {
                if (key_hashes[i] == kh) return P4J_SYNTAX;
            }
            if (key_cnt < 64u) key_hashes[key_cnt] = kh;
            key_cnt++;
            if ((rc = expect_ch(w, ':')) != P4J_OK) return rc;
            *canon_bytes += 1u; /* : */
            if ((rc = skip_provenance_value(w, canon_bytes)) != P4J_OK) return rc;
            if (*canon_bytes > 8192u) return P4J_RANGE;
            skip_ws(w);
            if (w->pos >= w->len) return P4J_SYNTAX;
            if (w->buf[w->pos] == '}') { w->pos++; w->depth--; return P4J_OK; }
            if (w->buf[w->pos] != ',') return P4J_SYNTAX;
            w->pos++;
        }
    }
    if (c == '[') {
        if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
        if (++w->tokens > P4J_MAX_TOKENS) return P4J_COMPLEXITY;
        w->pos++;
        *canon_bytes += 2u; /* [] */
        skip_ws(w);
        if (w->pos < w->len && w->buf[w->pos] == ']') {
            w->pos++; w->depth--; return P4J_OK;
        }
        uint32_t idx = 0;
        for (;;) {
            if (idx > 0u) *canon_bytes += 1u;
            int32_t rc = skip_provenance_value(w, canon_bytes);
            if (rc) return rc;
            if (*canon_bytes > 8192u) return P4J_RANGE;
            idx++;
            skip_ws(w);
            if (w->pos >= w->len) return P4J_SYNTAX;
            if (w->buf[w->pos] == ']') { w->pos++; w->depth--; return P4J_OK; }
            if (w->buf[w->pos] != ',') return P4J_SYNTAX;
            w->pos++;
        }
    }
    if (c == 't' && w->pos + 4u <= w->len && mem_eq(w->buf + w->pos, "true", 4)) {
        w->pos += 4u; *canon_bytes += 4u; return P4J_OK;
    }
    if (c == 'f' && w->pos + 5u <= w->len && mem_eq(w->buf + w->pos, "false", 5)) {
        w->pos += 5u; *canon_bytes += 5u; return P4J_OK;
    }
    if (c == 'n' && w->pos + 4u <= w->len && mem_eq(w->buf + w->pos, "null", 4)) {
        w->pos += 4u; *canon_bytes += 4u; return P4J_OK;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        uint32_t start = w->pos;
        if (++w->tokens > P4J_MAX_TOKENS) return P4J_COMPLEXITY;
        if (w->buf[w->pos] == '-') w->pos++;
        if (w->pos >= w->len || w->buf[w->pos] < '0' || w->buf[w->pos] > '9') return P4J_SYNTAX;
        if (w->buf[w->pos] == '0') {
            w->pos++;
            if (w->pos < w->len && w->buf[w->pos] >= '0' && w->buf[w->pos] <= '9') return P4J_SYNTAX;
        } else {
            while (w->pos < w->len && w->buf[w->pos] >= '0' && w->buf[w->pos] <= '9') w->pos++;
        }
        if (w->pos < w->len && w->buf[w->pos] == '.') {
            w->pos++;
            if (w->pos >= w->len || w->buf[w->pos] < '0' || w->buf[w->pos] > '9') return P4J_SYNTAX;
            while (w->pos < w->len && w->buf[w->pos] >= '0' && w->buf[w->pos] <= '9') w->pos++;
        }
        if (w->pos < w->len && (w->buf[w->pos] == 'e' || w->buf[w->pos] == 'E')) {
            w->pos++;
            if (w->pos < w->len && (w->buf[w->pos] == '+' || w->buf[w->pos] == '-')) w->pos++;
            if (w->pos >= w->len || w->buf[w->pos] < '0' || w->buf[w->pos] > '9') return P4J_SYNTAX;
            while (w->pos < w->len && w->buf[w->pos] >= '0' && w->buf[w->pos] <= '9') w->pos++;
        }
        *canon_bytes += (w->pos - start);
        return (*canon_bytes > 8192u) ? P4J_RANGE : P4J_OK;
    }
    return P4J_SYNTAX;
}

/* ---------- Native Sub-Parsers ---------- */
static int32_t parse_coefficients_obj(p4j_ws *w, uint8_t out48[48]) {
    int32_t rc = expect_ch(w, '{');
    if (rc) return rc;
    if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
    uint32_t seen = 0;
    for (;;) {
        uint32_t klen = 0;
        if ((rc = parse_string(w, w->strbuf, 64u, &klen, NULL)) != P4J_OK) return rc;
        if ((rc = expect_ch(w, ':')) != P4J_OK) return rc;
        if (str_eq_lit(w->strbuf, klen, "encoding")) {
            if (seen & 1u) return P4J_SYNTAX;
            seen |= 1u;
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->strbuf, 64u, &vlen, NULL)) != P4J_OK) return rc;
            if (!str_eq_lit(w->strbuf, vlen, "a7m4-b-delta-int16-v1")) return P4J_NATIVE;
        } else if (str_eq_lit(w->strbuf, klen, "values")) {
            if (seen & 2u) return P4J_SYNTAX;
            seen |= 2u;
            if ((rc = expect_ch(w, '[')) != P4J_OK) return rc;
            if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
            int16_t rows[3][8];
            for (uint32_t r = 0; r < 3u; r++) {
                if (r > 0u && (rc = expect_ch(w, ',')) != P4J_OK) return rc;
                if ((rc = expect_ch(w, '[')) != P4J_OK) return rc;
                if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
                for (uint32_t c = 0; c < 8u; c++) {
                    int64_t val = 0;
                    if (c > 0u && (rc = expect_ch(w, ',')) != P4J_OK) return rc;
                    if ((rc = parse_int_range(w, -32768, 32767, &val)) != P4J_OK) return rc;
                    rows[r][c] = (int16_t)val;
                    wr_le16(out48 + (r * 8u + c) * 2u, (uint16_t)(int16_t)val);
                }
                if ((rc = expect_ch(w, ']')) != P4J_OK) return rc;
                w->depth--;
            }
            if ((rc = expect_ch(w, ']')) != P4J_OK) return rc;
            w->depth--;
            /* Validate B + dA1 and B + dA2 stay within int16 range (matches native.coefficient_endpoints) */
            for (uint32_t r = 1u; r < 3u; r++) {
                for (uint32_t c = 0; c < 8u; c++) {
                    int32_t ep = (int32_t)rows[0][c] + (int32_t)rows[r][c];
                    if (ep < -32768 || ep > 32767) return P4J_RANGE;
                }
            }
        } else {
            return P4J_FIELDS;
        }
        skip_ws(w);
        if (w->pos >= w->len) return P4J_SYNTAX;
        if (w->buf[w->pos] == '}') { w->pos++; w->depth--; break; }
        if (w->buf[w->pos] != ',') return P4J_SYNTAX;
        w->pos++;
    }
    return (seen == 3u) ? P4J_OK : P4J_FIELDS;
}

static int32_t parse_matrices_obj(p4j_ws *w, uint8_t out576[576], uint32_t branch_idx) {
    int32_t rc = expect_ch(w, '{');
    if (rc) return rc;
    if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
    uint32_t seen = 0;
    w->diag_lo[branch_idx][0] = 0;     w->diag_hi[branch_idx][0] = 65535;
    w->diag_lo[branch_idx][1] = 0;     w->diag_hi[branch_idx][1] = 65535;
    w->diag_lo[branch_idx][2] = 0;     w->diag_hi[branch_idx][2] = 65535;
    for (;;) {
        uint32_t klen = 0;
        if ((rc = parse_string(w, w->strbuf, 64u, &klen, NULL)) != P4J_OK) return rc;
        if ((rc = expect_ch(w, ':')) != P4J_OK) return rc;
        if (str_eq_lit(w->strbuf, klen, "encoding")) {
            if (seen & 1u) return P4J_SYNTAX;
            seen |= 1u;
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->strbuf, 64u, &vlen, NULL)) != P4J_OK) return rc;
            if (!str_eq_lit(w->strbuf, vlen, "a7m4-3x16x6-int16-v1")) return P4J_NATIVE;
        } else if (str_eq_lit(w->strbuf, klen, "values")) {
            if (seen & 2u) return P4J_SYNTAX;
            seen |= 2u;
            if ((rc = expect_ch(w, '[')) != P4J_OK) return rc;
            if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
            uint32_t idx = 0;
            for (uint32_t e = 0; e < 3u; e++) {
                if (e > 0u && (rc = expect_ch(w, ',')) != P4J_OK) return rc;
                if ((rc = expect_ch(w, '[')) != P4J_OK) return rc;
                if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
                for (uint32_t g = 0; g < 16u; g++) {
                    if (g > 0u && (rc = expect_ch(w, ',')) != P4J_OK) return rc;
                    if ((rc = expect_ch(w, '[')) != P4J_OK) return rc;
                    if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
                    int32_t row6[6];
                    for (uint32_t k = 0; k < 6u; k++) {
                        int64_t val = 0;
                        if (k > 0u && (rc = expect_ch(w, ',')) != P4J_OK) return rc;
                        if ((rc = parse_int_range(w, -32768, 32767, &val)) != P4J_OK) return rc;
                        if (val == -32768) return P4J_RANGE; /* matrix negation overflow */
                        row6[k] = (int32_t)val;
                        wr_le16(out576 + idx * 2u, (uint16_t)(int16_t)val);
                        idx++;
                    }
                    if ((rc = expect_ch(w, ']')) != P4J_OK) return rc;
                    w->depth--;
                    for (uint32_t ch = 0; ch < 3u; ch++) {
                        int32_t ab = row6[ch * 2u] + row6[ch * 2u + 1u];
                        int32_t lo = -32768 - ab;
                        int32_t hi =  32767 - ab;
                        if (lo > w->diag_lo[branch_idx][ch]) w->diag_lo[branch_idx][ch] = lo;
                        if (hi < w->diag_hi[branch_idx][ch]) w->diag_hi[branch_idx][ch] = hi;
                    }
                }
                if ((rc = expect_ch(w, ']')) != P4J_OK) return rc;
                w->depth--;
            }
            if ((rc = expect_ch(w, ']')) != P4J_OK) return rc;
            w->depth--;
            for (uint32_t ch = 0; ch < 3u; ch++) {
                int32_t lo = w->diag_lo[branch_idx][ch];
                int32_t hi = w->diag_hi[branch_idx][ch];
                if (lo > hi || lo > 1024 || hi < 2048) return P4J_RANGE;
            }
        } else {
            return P4J_FIELDS;
        }
        skip_ws(w);
        if (w->pos >= w->len) return P4J_SYNTAX;
        if (w->buf[w->pos] == '}') { w->pos++; w->depth--; break; }
        if (w->buf[w->pos] != ',') return P4J_SYNTAX;
        w->pos++;
    }
    return (seen == 3u) ? P4J_OK : P4J_FIELDS;
}

static int32_t parse_gamma_obj(p4j_ws *w, uint8_t *out, uint32_t n_records, int is_live) {
    int32_t rc = expect_ch(w, '{');
    if (rc) return rc;
    if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
    uint32_t seen = 0;
    for (;;) {
        uint32_t klen = 0;
        if ((rc = parse_string(w, w->strbuf, 64u, &klen, NULL)) != P4J_OK) return rc;
        if ((rc = expect_ch(w, ':')) != P4J_OK) return rc;
        if (str_eq_lit(w->strbuf, klen, "encoding")) {
            if (seen & 1u) return P4J_SYNTAX;
            seen |= 1u;
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->strbuf, 64u, &vlen, NULL)) != P4J_OK) return rc;
            if (!str_eq_lit(w->strbuf, vlen, "a7m4-native-record-572-v1")) return P4J_NATIVE;
        } else if (str_eq_lit(w->strbuf, klen, "records")) {
            if (seen & 2u) return P4J_SYNTAX;
            seen |= 2u;
            if ((rc = expect_ch(w, '[')) != P4J_OK) return rc;
            if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
            for (uint32_t r = 0; r < n_records; r++) {
                if (r > 0u && (rc = expect_ch(w, ',')) != P4J_OK) return rc;
                if ((rc = expect_ch(w, '[')) != P4J_OK) return rc;
                if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
                uint8_t *rec = out + r * 572u;
                for (uint32_t b = 0; b < 572u; b++) {
                    int64_t val = 0;
                    if (b > 0u && (rc = expect_ch(w, ',')) != P4J_OK) return rc;
                    if ((rc = parse_int_range(w, 0, 255, &val)) != P4J_OK) return rc;
                    rec[b] = (uint8_t)val;
                }
                if ((rc = expect_ch(w, ']')) != P4J_OK) return rc;
                w->depth--;
                uint32_t ctx = is_live ? 6u : r;
                if (!validate_gamma_record(rec, ctx, is_live)) return P4J_NATIVE;
            }
            if ((rc = expect_ch(w, ']')) != P4J_OK) return rc;
            w->depth--;
        } else {
            return P4J_FIELDS;
        }
        skip_ws(w);
        if (w->pos >= w->len) return P4J_SYNTAX;
        if (w->buf[w->pos] == '}') { w->pos++; w->depth--; break; }
        if (w->buf[w->pos] != ',') return P4J_SYNTAX;
        w->pos++;
    }
    return (seen == 3u) ? P4J_OK : P4J_FIELDS;
}

static int32_t parse_branch_obj(p4j_ws *w, uint8_t *dst, uint32_t n_gamma, int is_live, uint32_t branch_idx) {
    int32_t rc = expect_ch(w, '{');
    if (rc) return rc;
    if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
    uint32_t seen = 0;
    for (;;) {
        uint32_t klen = 0;
        if ((rc = parse_string(w, w->strbuf, 64u, &klen, NULL)) != P4J_OK) return rc;
        if ((rc = expect_ch(w, ':')) != P4J_OK) return rc;
        if (str_eq_lit(w->strbuf, klen, "coefficients")) {
            if (seen & 1u) return P4J_SYNTAX;
            seen |= 1u;
            rc = parse_coefficients_obj(w, dst + A9CLUT_BR_CC1_OFF);
        } else if (str_eq_lit(w->strbuf, klen, "matrices")) {
            if (seen & 2u) return P4J_SYNTAX;
            seen |= 2u;
            rc = parse_matrices_obj(w, dst + A9CLUT_BR_BLK13_OFF, branch_idx);
        } else if (str_eq_lit(w->strbuf, klen, "gamma")) {
            if (seen & 4u) return P4J_SYNTAX;
            seen |= 4u;
            rc = parse_gamma_obj(w, dst + A9CLUT_BR_GAMMA_OFF, n_gamma, is_live);
        } else {
            return P4J_FIELDS;
        }
        if (rc) return rc;
        skip_ws(w);
        if (w->pos >= w->len) return P4J_SYNTAX;
        if (w->buf[w->pos] == '}') { w->pos++; w->depth--; break; }
        if (w->buf[w->pos] != ',') return P4J_SYNTAX;
        w->pos++;
    }
    return (seen == 7u) ? P4J_OK : P4J_FIELDS;
}

static int32_t parse_grid_4d(p4j_ws *w, int8_t out[1215]) {
    int32_t rc = expect_ch(w, '[');
    if (rc) return rc;
    if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
    uint32_t idx = 0;
    for (uint32_t d0 = 0; d0 < 3u; d0++) {
        if (d0 > 0u && (rc = expect_ch(w, ',')) != P4J_OK) return rc;
        if ((rc = expect_ch(w, '[')) != P4J_OK) return rc;
        if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
        for (uint32_t d1 = 0; d1 < 5u; d1++) {
            if (d1 > 0u && (rc = expect_ch(w, ',')) != P4J_OK) return rc;
            if ((rc = expect_ch(w, '[')) != P4J_OK) return rc;
            if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
            for (uint32_t d2 = 0; d2 < 9u; d2++) {
                if (d2 > 0u && (rc = expect_ch(w, ',')) != P4J_OK) return rc;
                if ((rc = expect_ch(w, '[')) != P4J_OK) return rc;
                if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
                for (uint32_t d3 = 0; d3 < 9u; d3++) {
                    int64_t val = 0;
                    if (d3 > 0u && (rc = expect_ch(w, ',')) != P4J_OK) return rc;
                    if ((rc = parse_int_range(w, -64, 63, &val)) != P4J_OK) return rc;
                    out[idx++] = (int8_t)val;
                }
                if ((rc = expect_ch(w, ']')) != P4J_OK) return rc;
                w->depth--;
            }
            if ((rc = expect_ch(w, ']')) != P4J_OK) return rc;
            w->depth--;
        }
        if ((rc = expect_ch(w, ']')) != P4J_OK) return rc;
        w->depth--;
    }
    if ((rc = expect_ch(w, ']')) != P4J_OK) return rc;
    w->depth--;
    return P4J_OK;
}

static int32_t parse_grid_obj(p4j_ws *w) {
    int32_t rc = expect_ch(w, '{');
    if (rc) return rc;
    if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
    uint32_t seen = 0;
    uint32_t mode = 2u; /* 0=disabled, 1=custom, 2=unset */
    for (;;) {
        uint32_t klen = 0;
        if ((rc = parse_string(w, w->strbuf, 64u, &klen, NULL)) != P4J_OK) return rc;
        if ((rc = expect_ch(w, ':')) != P4J_OK) return rc;
        if (str_eq_lit(w->strbuf, klen, "mode")) {
            if (seen & 1u) return P4J_SYNTAX;
            seen |= 1u;
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->strbuf, 64u, &vlen, NULL)) != P4J_OK) return rc;
            if (str_eq_lit(w->strbuf, vlen, "disabled")) mode = 0u;
            else if (str_eq_lit(w->strbuf, vlen, "custom")) mode = 1u;
            else return P4J_NATIVE;
        } else if (str_eq_lit(w->strbuf, klen, "encoding")) {
            if (seen & 2u) return P4J_SYNTAX;
            seen |= 2u;
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->strbuf, 64u, &vlen, NULL)) != P4J_OK) return rc;
            if (!str_eq_lit(w->strbuf, vlen, "a7m4-grid405-native-s7-v1")) return P4J_NATIVE;
        } else if (str_eq_lit(w->strbuf, klen, "photo")) {
            if (seen & 4u) return P4J_SYNTAX;
            seen |= 4u;
            rc = parse_grid_4d(w, (int8_t *)(w->res.envelope + A9CLUT_P3_GRID_OFF));
            if (rc) return rc;
        } else if (str_eq_lit(w->strbuf, klen, "live")) {
            if (seen & 8u) return P4J_SYNTAX;
            seen |= 8u;
            rc = parse_grid_4d(w, (int8_t *)(w->res.envelope + A9CLUT_P3_GRID_OFF + A9CLUT_P3_GRID_BRANCH_BYTES));
            if (rc) return rc;
        } else {
            return P4J_FIELDS;
        }
        skip_ws(w);
        if (w->pos >= w->len) return P4J_SYNTAX;
        if (w->buf[w->pos] == '}') { w->pos++; w->depth--; break; }
        if (w->buf[w->pos] != ',') return P4J_SYNTAX;
        w->pos++;
    }
    if (mode == 0u) {
        if (seen != 1u) return P4J_FIELDS;
        w->res.grid_mode = 0u;
        return P4J_OK;
    }
    if (mode == 1u) {
        if (seen != 15u) return P4J_FIELDS;
        w->res.grid_mode = 1u;
        return P4J_OK;
    }
    return P4J_FIELDS;
}

static int32_t parse_parameters_obj(p4j_ws *w) {
    int32_t rc = expect_ch(w, '{');
    if (rc) return rc;
    if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
    uint32_t seen = 0;
    for (;;) {
        uint32_t klen = 0;
        if ((rc = parse_string(w, w->strbuf, 64u, &klen, NULL)) != P4J_OK) return rc;
        if ((rc = expect_ch(w, ':')) != P4J_OK) return rc;
        if (str_eq_lit(w->strbuf, klen, "photo")) {
            if (seen & 1u) return P4J_SYNTAX;
            seen |= 1u;
            rc = parse_branch_obj(w, w->res.envelope + A9CLUT_P3_PHOTO_OFF, 7u, 0, 0u);
        } else if (str_eq_lit(w->strbuf, klen, "live")) {
            if (seen & 2u) return P4J_SYNTAX;
            seen |= 2u;
            rc = parse_branch_obj(w, w->res.envelope + A9CLUT_P3_LIVE_OFF, 1u, 1, 1u);
        } else if (str_eq_lit(w->strbuf, klen, "grid")) {
            if (seen & 4u) return P4J_SYNTAX;
            seen |= 4u;
            rc = parse_grid_obj(w);
        } else {
            return P4J_FIELDS;
        }
        if (rc) return rc;
        skip_ws(w);
        if (w->pos >= w->len) return P4J_SYNTAX;
        if (w->buf[w->pos] == '}') { w->pos++; w->depth--; break; }
        if (w->buf[w->pos] != ',') return P4J_SYNTAX;
        w->pos++;
    }
    w->params_mask = seen;
    return (seen == 7u) ? P4J_OK : P4J_FIELDS;
}

static int32_t parse_defaults_obj(p4j_ws *w) {
    static const char *const NAMES[8] = {
        "contrast", "highlights", "shadows", "fade",
        "saturation", "sharpness", "sharpness_range", "clarity"
    };
    static const int8_t LO[8] = { -9, -9, -9, 0, -9, 0, 1, 0 };
    static const int8_t HI[8] = {  9,  9,  9, 9,  9, 9, 5, 9 };

    int32_t rc = expect_ch(w, '{');
    if (rc) return rc;
    if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
    uint32_t seen = 0;
    for (;;) {
        uint32_t klen = 0;
        if ((rc = parse_string(w, w->strbuf, 64u, &klen, NULL)) != P4J_OK) return rc;
        if ((rc = expect_ch(w, ':')) != P4J_OK) return rc;
        int found = -1;
        for (int i = 0; i < 8; i++) {
            if (str_eq_lit(w->strbuf, klen, NAMES[i])) { found = i; break; }
        }
        if (found < 0) return P4J_FIELDS;
        if (seen & (1u << found)) return P4J_SYNTAX;
        seen |= (1u << found);
        int64_t val = 0;
        if ((rc = parse_int_range(w, LO[found], HI[found], &val)) != P4J_OK) return rc;
        w->defaults[found] = (int16_t)val;
        skip_ws(w);
        if (w->pos >= w->len) return P4J_SYNTAX;
        if (w->buf[w->pos] == '}') { w->pos++; w->depth--; break; }
        if (w->buf[w->pos] != ',') return P4J_SYNTAX;
        w->pos++;
    }
    w->defaults_mask = seen;
    return (seen == 0xFFu) ? P4J_OK : P4J_FIELDS;
}

static int32_t parse_capabilities_arr(p4j_ws *w) {
    static const char *const ALL_CAPS[4] = {
        "native-coeff-matrix-v1",
        "native-grid405-separate-v1",
        "native-photo7-live1-gamma-v1",
        "whole-generation-v1"
    };
    int32_t rc = expect_ch(w, '[');
    if (rc) return rc;
    if (++w->depth > P4J_MAX_DEPTH) return P4J_DEPTH;
    skip_ws(w);
    if (w->pos < w->len && w->buf[w->pos] == ']') {
        w->pos++; w->depth--; return P4J_NATIVE;
    }
    int prev_idx = -1;
    uint32_t mask = 0, cnt = 0;
    for (;;) {
        uint32_t slen = 0;
        if ((rc = parse_string(w, w->strbuf, 64u, &slen, NULL)) != P4J_OK) return rc;
        int found = -1;
        for (int i = 0; i < 4; i++) {
            if (str_eq_lit(w->strbuf, slen, ALL_CAPS[i])) { found = i; break; }
        }
        if (found < 0 || found <= prev_idx) return P4J_NATIVE; /* must be sorted, exact, unique */
        prev_idx = found;
        mask |= (1u << found);
        cnt++;
        skip_ws(w);
        if (w->pos >= w->len) return P4J_SYNTAX;
        if (w->buf[w->pos] == ']') { w->pos++; w->depth--; break; }
        if (w->buf[w->pos] != ',') return P4J_SYNTAX;
        w->pos++;
    }
    w->req_caps_mask = mask;
    w->req_caps_count = cnt;
    return P4J_OK;
}

/* Parse canonical lowercase hyphenated non-zero UUID (36 chars) */
static int parse_uuid_canonical(const char *s, uint32_t len, uint8_t out[16]) {
    if (len != 36u) return 0;
    uint32_t oi = 0, nz = 0;
    for (uint32_t i = 0; i < 36u; ) {
        if (i == 8u || i == 13u || i == 18u || i == 23u) {
            if (s[i] != '-') return 0;
            i++;
        } else {
            int hi = hex_val_lower((uint8_t)s[i]);
            int lo = hex_val_lower((uint8_t)s[i + 1u]);
            if (hi < 0 || lo < 0) return 0;
            uint8_t b = (uint8_t)((hi << 4) | lo);
            out[oi++] = b;
            nz |= b;
            i += 2u;
        }
    }
    return (oi == 16u && nz != 0u);
}

static int parse_sha256_hex(const char *s, uint32_t len, uint8_t out[32]) {
    if (len != 64u) return 0;
    for (uint32_t i = 0; i < 32u; i++) {
        int hi = hex_val_lower((uint8_t)s[i * 2u]);
        int lo = hex_val_lower((uint8_t)s[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

/* ---------- Canonical Runtime SHA-256 Streamer (exact match to look_v2.runtime_hash) ---------- */
static void stream_branch_canonical(sha256_ctx *h, const uint8_t *br, uint32_t n_gamma) {
    sha256_str(h, "{\"coefficients\":{\"encoding\":\"a7m4-b-delta-int16-v1\",\"values\":[");
    for (uint32_t r = 0; r < 3u; r++) {
        if (r) sha256_update(h, ",", 1);
        sha256_update(h, "[", 1);
        for (uint32_t c = 0; c < 8u; c++) {
            if (c) sha256_update(h, ",", 1);
            sha256_int(h, rd_le16s(br + A9CLUT_BR_CC1_OFF + (r * 8u + c) * 2u));
        }
        sha256_update(h, "]", 1);
    }
    sha256_str(h, "]},\"gamma\":{\"encoding\":\"a7m4-native-record-572-v1\",\"records\":[");
    for (uint32_t r = 0; r < n_gamma; r++) {
        if (r) sha256_update(h, ",", 1);
        sha256_update(h, "[", 1);
        const uint8_t *rec = br + A9CLUT_BR_GAMMA_OFF + r * 572u;
        for (uint32_t b = 0; b < 572u; b++) {
            if (b) sha256_update(h, ",", 1);
            sha256_int(h, rec[b]);
        }
        sha256_update(h, "]", 1);
    }
    sha256_str(h, "]},\"matrices\":{\"encoding\":\"a7m4-3x16x6-int16-v1\",\"values\":[");
    uint32_t idx = 0;
    for (uint32_t e = 0; e < 3u; e++) {
        if (e) sha256_update(h, ",", 1);
        sha256_update(h, "[", 1);
        for (uint32_t g = 0; g < 16u; g++) {
            if (g) sha256_update(h, ",", 1);
            sha256_update(h, "[", 1);
            for (uint32_t k = 0; k < 6u; k++) {
                if (k) sha256_update(h, ",", 1);
                sha256_int(h, rd_le16s(br + A9CLUT_BR_BLK13_OFF + idx * 2u));
                idx++;
            }
            sha256_update(h, "]", 1);
        }
        sha256_update(h, "]", 1);
    }
    sha256_str(h, "]}}");
}

static void stream_grid_4d_canonical(sha256_ctx *h, const int8_t grid[1215]) {
    uint32_t idx = 0;
    sha256_update(h, "[", 1);
    for (uint32_t d0 = 0; d0 < 3u; d0++) {
        if (d0) sha256_update(h, ",", 1);
        sha256_update(h, "[", 1);
        for (uint32_t d1 = 0; d1 < 5u; d1++) {
            if (d1) sha256_update(h, ",", 1);
            sha256_update(h, "[", 1);
            for (uint32_t d2 = 0; d2 < 9u; d2++) {
                if (d2) sha256_update(h, ",", 1);
                sha256_update(h, "[", 1);
                for (uint32_t d3 = 0; d3 < 9u; d3++) {
                    if (d3) sha256_update(h, ",", 1);
                    sha256_int(h, grid[idx++]);
                }
                sha256_update(h, "]", 1);
            }
            sha256_update(h, "]", 1);
        }
        sha256_update(h, "]", 1);
    }
    sha256_update(h, "]", 1);
}

static void compute_runtime_sha256(const p4j_ws *w, uint8_t out[32]) {
    /* Sorted keys of RUNTIME_KEYS:
     * defaults, draft, engine_abi, format, id, mode, model, name, parameters,
     * required_capabilities, revision, version */
    static const uint8_t PREFIX[9] = { 'C','A','M','L','O','O','K','2',0 };
    sha256_ctx h;
    sha256_init(&h);
    sha256_update(&h, PREFIX, sizeof(PREFIX));
    sha256_str(&h, "{\"defaults\":{\"clarity\":");       sha256_int(&h, w->defaults[7]);
    sha256_str(&h, ",\"contrast\":");                     sha256_int(&h, w->defaults[0]);
    sha256_str(&h, ",\"fade\":");                         sha256_int(&h, w->defaults[3]);
    sha256_str(&h, ",\"highlights\":");                   sha256_int(&h, w->defaults[1]);
    sha256_str(&h, ",\"saturation\":");                   sha256_int(&h, w->defaults[4]);
    sha256_str(&h, ",\"shadows\":");                      sha256_int(&h, w->defaults[2]);
    sha256_str(&h, ",\"sharpness\":");                    sha256_int(&h, w->defaults[5]);
    sha256_str(&h, ",\"sharpness_range\":");              sha256_int(&h, w->defaults[6]);
    sha256_str(&h, "},\"draft\":");
    sha256_str(&h, w->draft_val ? "true" : "false");
    sha256_str(&h, ",\"engine_abi\":131072,\"format\":\"camera-look\",\"id\":\"");
    sha256_update(&h, w->id_str, w->id_len);
    sha256_str(&h, "\",\"mode\":\"photo\",\"model\":\"ILCE-7M4\",\"name\":");
    sha256_json_string(&h, w->res.name, w->res.name_bytes);
    sha256_str(&h, ",\"parameters\":{\"grid\":");
    if (w->res.grid_mode == 0u) {
        sha256_str(&h, "{\"mode\":\"disabled\"}");
    } else {
        sha256_str(&h, "{\"encoding\":\"a7m4-grid405-native-s7-v1\",\"live\":");
        stream_grid_4d_canonical(&h, (const int8_t *)(w->res.envelope + A9CLUT_P3_GRID_OFF + A9CLUT_P3_GRID_BRANCH_BYTES));
        sha256_str(&h, ",\"mode\":\"custom\",\"photo\":");
        stream_grid_4d_canonical(&h, (const int8_t *)(w->res.envelope + A9CLUT_P3_GRID_OFF));
        sha256_update(&h, "}", 1);
    }
    sha256_str(&h, ",\"live\":");
    stream_branch_canonical(&h, w->res.envelope + A9CLUT_P3_LIVE_OFF, 1u);
    sha256_str(&h, ",\"photo\":");
    stream_branch_canonical(&h, w->res.envelope + A9CLUT_P3_PHOTO_OFF, 7u);
    sha256_str(&h, "},\"required_capabilities\":");
    if (w->res.grid_mode == 0u) {
        sha256_str(&h, "[\"native-coeff-matrix-v1\",\"native-photo7-live1-gamma-v1\",\"whole-generation-v1\"]");
    } else {
        sha256_str(&h, "[\"native-coeff-matrix-v1\",\"native-grid405-separate-v1\",\"native-photo7-live1-gamma-v1\",\"whole-generation-v1\"]");
    }
    sha256_str(&h, ",\"revision\":");
    sha256_int(&h, (int64_t)w->res.revision);
    sha256_str(&h, ",\"version\":2}");
    sha256_final(&h, out);
}

/* ---------- Pre-scan container depth <= 16 (matching look_v2._depth) ---------- */
static int32_t prescan_depth(const uint8_t *p, uint32_t n) {
    int32_t depth = 0;
    int quoted = 0, escaped = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        if (quoted) {
            if (escaped) escaped = 0;
            else if (c == '\\') escaped = 1;
            else if (c == '"') quoted = 0;
        } else if (c == '"') {
            quoted = 1;
        } else if (c == '{' || c == '[') {
            if (++depth > (int32_t)P4J_MAX_DEPTH) return P4J_DEPTH;
        } else if (c == '}' || c == ']') {
            if (--depth < 0) return P4J_SYNTAX;
        }
    }
    if (quoted || depth != 0) return P4J_SYNTAX;
    return P4J_OK;
}

static int ranges_overlap(const void *a, size_t alen, const void *b, size_t blen) {
    uintptr_t a0 = (uintptr_t)a, a1 = a0 + alen;
    uintptr_t b0 = (uintptr_t)b, b1 = b0 + blen;
    return (a0 < b1) && (b0 < a1);
}

/* ---------- Public Entry Point ---------- */
int32_t p4_json_compile(const uint8_t *input, uint32_t input_bytes,
                        void *workspace, uint32_t workspace_bytes,
                        p4_json_result *output) {
    if (!input || !workspace || !output || workspace_bytes < P4_JSON_WORKSPACE_BYTES)
        return P4J_ARGUMENT;
    if (input_bytes == 0u || input_bytes > P4_JSON_MAX_BYTES)
        return P4J_SIZE;
    if (ranges_overlap(input, input_bytes, workspace, workspace_bytes) ||
        ranges_overlap(input, input_bytes, output, sizeof(*output)) ||
        ranges_overlap(workspace, workspace_bytes, output, sizeof(*output)))
        return P4J_ARGUMENT;

    /* Align workspace up to 8 bytes */
    uintptr_t aligned = ((uintptr_t)workspace + 7u) & ~(uintptr_t)7u;
    p4j_ws *w = (p4j_ws *)aligned;
    mem_zero(w, sizeof(*w));

    /* Compute raw file SHA-256 before BOM stripping */
    p4_json_sha256(input, input_bytes, w->res.file_sha256);

    /* Validate full UTF-8 before parsing */
    if (!validate_utf8_bytes(input, input_bytes)) return P4J_UTF8;

    /* Strip optional UTF-8 BOM (matching utf-8-sig) */
    uint32_t start = 0;
    if (input_bytes >= 3u && input[0] == 0xEFu && input[1] == 0xBBu && input[2] == 0xBFu)
        start = 3u;
    w->buf = input + start;
    w->len = input_bytes - start;

    int32_t rc = prescan_depth(w->buf, w->len);
    if (rc) return rc;

    /* Parse root JSON object */
    if ((rc = expect_ch(w, '{')) != P4J_OK) return rc;
    w->depth = 1u;
    skip_ws(w);
    if (w->pos < w->len && w->buf[w->pos] == '}') return P4J_FIELDS;

    /* Root key bit indices:
     *  0:format 1:version 2:model 3:engine_abi 4:required_capabilities
     *  5:id 6:revision 7:draft 8:mode 9:name 10:parameters 11:defaults
     * 12:author 13:description 14:payload_sha256 15:provenance(optional) */
    const uint32_t REQUIRED_ROOT_MASK = 0x7FFFu;

    for (;;) {
        uint32_t klen = 0;
        if ((rc = parse_string(w, w->strbuf, 64u, &klen, NULL)) != P4J_OK) return rc;
        if ((rc = expect_ch(w, ':')) != P4J_OK) return rc;

        if (str_eq_lit(w->strbuf, klen, "format")) {
            if (w->root_mask & (1u << 0)) return P4J_SYNTAX;
            w->root_mask |= (1u << 0);
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->strbuf, 64u, &vlen, NULL)) != P4J_OK) return rc;
            if (!str_eq_lit(w->strbuf, vlen, "camera-look")) return P4J_TARGET;
        } else if (str_eq_lit(w->strbuf, klen, "version")) {
            if (w->root_mask & (1u << 1)) return P4J_SYNTAX;
            w->root_mask |= (1u << 1);
            int64_t val = 0;
            if ((rc = parse_int64(w, &val)) != P4J_OK) return rc;
            if (val != 2) return P4J_TARGET;
        } else if (str_eq_lit(w->strbuf, klen, "model")) {
            if (w->root_mask & (1u << 2)) return P4J_SYNTAX;
            w->root_mask |= (1u << 2);
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->strbuf, 64u, &vlen, NULL)) != P4J_OK) return rc;
            if (!str_eq_lit(w->strbuf, vlen, "ILCE-7M4")) return P4J_TARGET;
        } else if (str_eq_lit(w->strbuf, klen, "engine_abi")) {
            if (w->root_mask & (1u << 3)) return P4J_SYNTAX;
            w->root_mask |= (1u << 3);
            int64_t val = 0;
            if ((rc = parse_int64(w, &val)) != P4J_OK) return rc;
            if (val != (int64_t)P4_JSON_ENGINE_ABI) return P4J_TARGET;
        } else if (str_eq_lit(w->strbuf, klen, "required_capabilities")) {
            if (w->root_mask & (1u << 4)) return P4J_SYNTAX;
            w->root_mask |= (1u << 4);
            if ((rc = parse_capabilities_arr(w)) != P4J_OK) return rc;
        } else if (str_eq_lit(w->strbuf, klen, "id")) {
            if (w->root_mask & (1u << 5)) return P4J_SYNTAX;
            w->root_mask |= (1u << 5);
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->id_str, 39u, &vlen, NULL)) != P4J_OK) return rc;
            w->id_len = vlen;
            if (!parse_uuid_canonical(w->id_str, vlen, w->res.uuid)) return P4J_IDENTITY;
        } else if (str_eq_lit(w->strbuf, klen, "revision")) {
            if (w->root_mask & (1u << 6)) return P4J_SYNTAX;
            w->root_mask |= (1u << 6);
            int64_t val = 0;
            if ((rc = parse_int_range(w, 1, 0xFFFFFFFFLL, &val)) != P4J_OK)
                return (rc == P4J_RANGE) ? P4J_IDENTITY : rc;
            w->res.revision = (uint32_t)val;
        } else if (str_eq_lit(w->strbuf, klen, "draft")) {
            if (w->root_mask & (1u << 7)) return P4J_SYNTAX;
            w->root_mask |= (1u << 7);
            if ((rc = parse_bool(w, &w->draft_val)) != P4J_OK) return rc;
        } else if (str_eq_lit(w->strbuf, klen, "mode")) {
            if (w->root_mask & (1u << 8)) return P4J_SYNTAX;
            w->root_mask |= (1u << 8);
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->strbuf, 64u, &vlen, NULL)) != P4J_OK) return rc;
            if (!str_eq_lit(w->strbuf, vlen, "photo")) return P4J_TARGET;
        } else if (str_eq_lit(w->strbuf, klen, "name")) {
            if (w->root_mask & (1u << 9)) return P4J_SYNTAX;
            w->root_mask |= (1u << 9);
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->res.name, 63u, &vlen, NULL)) != P4J_OK) return rc;
            if (!validate_text_policy((const uint8_t *)w->res.name, vlen, 63u, 0, 1)) return P4J_FIELDS;
            w->res.name_bytes = vlen;
        } else if (str_eq_lit(w->strbuf, klen, "parameters")) {
            if (w->root_mask & (1u << 10)) return P4J_SYNTAX;
            w->root_mask |= (1u << 10);
            if ((rc = parse_parameters_obj(w)) != P4J_OK) return rc;
        } else if (str_eq_lit(w->strbuf, klen, "defaults")) {
            if (w->root_mask & (1u << 11)) return P4J_SYNTAX;
            w->root_mask |= (1u << 11);
            if ((rc = parse_defaults_obj(w)) != P4J_OK) return rc;
        } else if (str_eq_lit(w->strbuf, klen, "author")) {
            if (w->root_mask & (1u << 12)) return P4J_SYNTAX;
            w->root_mask |= (1u << 12);
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->strbuf, 63u, &vlen, NULL)) != P4J_OK) return rc;
            if (!validate_text_policy((const uint8_t *)w->strbuf, vlen, 63u, 0, 0)) return P4J_FIELDS;
        } else if (str_eq_lit(w->strbuf, klen, "description")) {
            if (w->root_mask & (1u << 13)) return P4J_SYNTAX;
            w->root_mask |= (1u << 13);
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->strbuf, 1024u, &vlen, NULL)) != P4J_OK) return rc;
            if (!validate_text_policy((const uint8_t *)w->strbuf, vlen, 1024u, 1, 0)) return P4J_FIELDS;
        } else if (str_eq_lit(w->strbuf, klen, "payload_sha256")) {
            if (w->root_mask & (1u << 14)) return P4J_SYNTAX;
            w->root_mask |= (1u << 14);
            uint32_t vlen = 0;
            if ((rc = parse_string(w, w->strbuf, 65u, &vlen, NULL)) != P4J_OK) return rc;
            if (!parse_sha256_hex(w->strbuf, vlen, w->expected_sha)) return P4J_HASH;
        } else if (str_eq_lit(w->strbuf, klen, "provenance")) {
            if (w->root_mask & (1u << 15)) return P4J_SYNTAX;
            w->root_mask |= (1u << 15);
            skip_ws(w);
            if (w->pos >= w->len || w->buf[w->pos] != '{') return P4J_FIELDS;
            uint32_t prov_bytes = 0;
            if ((rc = skip_provenance_value(w, &prov_bytes)) != P4J_OK) return rc;
            if (prov_bytes > 8192u) return P4J_RANGE;
        } else {
            return P4J_FIELDS;
        }

        skip_ws(w);
        if (w->pos >= w->len) return P4J_SYNTAX;
        if (w->buf[w->pos] == '}') { w->pos++; w->depth--; break; }
        if (w->buf[w->pos] != ',') return P4J_SYNTAX;
        w->pos++;
    }

    skip_ws(w);
    if (w->pos != w->len) return P4J_SYNTAX;
    if ((w->root_mask & REQUIRED_ROOT_MASK) != REQUIRED_ROOT_MASK) return P4J_FIELDS;

    /* Production compiler rejects draft looks */
    if (w->draft_val) return P4J_DRAFT;

    /* Verify required_capabilities matches grid_mode exactly */
    uint32_t want_caps = w->res.grid_mode ? 0xFu : 0xDu; /* bits 0,2,3 (+ bit 1 if grid) */
    if (w->req_caps_mask != want_caps) return P4J_NATIVE;

    /* Compute & verify canonical runtime content hash */
    compute_runtime_sha256(w, w->res.content_sha256);
    if (!mem_eq(w->res.content_sha256, w->expected_sha, 32u)) return P4J_HASH;

    /* Pack photo defaults (8 x int16) at photo_branch + 4628 */
    for (uint32_t i = 0; i < 8u; i++) {
        wr_le16(w->res.envelope + A9CLUT_P3_PHOTO_OFF + A9CLUT_BR_DEFAULTS_OFF + i * 2u,
                (uint16_t)w->defaults[i]);
    }

    /* Pack diagonal_domains[24]: photo (3x u16 lo,hi) then live (3x u16 lo,hi) */
    for (uint32_t b = 0; b < 2u; b++) {
        for (uint32_t ch = 0; ch < 3u; ch++) {
            uint32_t off = (b * 3u + ch) * 4u;
            wr_le16(w->res.diagonal_domains + off,      (uint16_t)w->diag_lo[b][ch]);
            wr_le16(w->res.diagonal_domains + off + 2u, (uint16_t)w->diag_hi[b][ch]);
        }
    }

    /* Assemble 128-byte P3 envelope header */
    uint32_t total = w->res.grid_mode ? A9CLUT_P3_FULL_BYTES : A9CLUT_P3_BASE_BYTES;
    w->res.envelope_bytes = total;

    a9clut_p3_header hdr;
    mem_zero(&hdr, sizeof(hdr));
    hdr.magic       = A9CLUT_P3_MAGIC;
    hdr.engine_abi  = P4_JSON_ENGINE_ABI;
    hdr.flags       = w->res.grid_mode ? A9CLUT_P3_FLAG_HAS_GRID : 0u;
    hdr.total_bytes = total;
    hdr.photo_bytes = A9CLUT_P3_PHOTO_BYTES;
    hdr.live_bytes  = A9CLUT_P3_LIVE_BYTES;
    hdr.grid_bytes  = w->res.grid_mode ? A9CLUT_P3_GRID_BYTES : 0u;
    hdr.revision    = w->res.revision;
    mem_copy(hdr.uuid, w->res.uuid, 16u);
    mem_copy(hdr.content_sha256, w->res.content_sha256, 32u);
    mem_copy(hdr.diagonal_domains, w->res.diagonal_domains, 24u);
    hdr.payload_crc32 = ~cache_crc_update(~0u, w->res.envelope + A9CLUT_P3_HDR_BYTES, total - A9CLUT_P3_HDR_BYTES);
    hdr.header_crc32  = ~cache_crc_update(~0u, &hdr, (uint32_t)offsetof(a9clut_p3_header, header_crc32));
    mem_copy(w->res.envelope, &hdr, sizeof(hdr));

    /* Only copy to caller output upon complete success */
    mem_copy(output, &w->res, sizeof(*output));
    return P4J_OK;
}
