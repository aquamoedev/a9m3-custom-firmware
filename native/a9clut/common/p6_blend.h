#ifndef A9CLUT_P6_BLEND_H
#define A9CLUT_P6_BLEND_H

#include <stdint.h>
#include "a9clut_abi.h"
#include "a9clut_proto.h"
#include "p4_library.h"

/* ============================================================================
 * Fixed-point Strength (10..100%) & 8-Parameter Materializer
 * Shared by host verification tests and CP color_engine.c (ARMv7 Thumb-2).
 * Every materialized A9M3 Gamma record is 576 bytes with +0x23C = 2!
 * ============================================================================ */

/* Per-bank materialized runtime payload held in CP SOLID heap (~7.4 KiB/bank) */
typedef struct {
    int16_t  photo_cc1[24];                 /* 48 B: B[8], dA1[8], dA2[8] */
    int16_t  live_cc1[24];                  /* 48 B: B[8], dA1[8], dA2[8] */
    int16_t  photo_blk13[3 * 16 * 6];       /* 576 B */
    int16_t  live_blk13[3 * 16 * 6];        /* 576 B */
    uint8_t  photo_gamma[7][A9CLUT_CP_GAMMA_REC_BYTES]; /* 7 * 576 = 4032 B */
    uint8_t  live_gamma[A9CLUT_CP_GAMMA_REC_BYTES];     /* 1 * 576 = 576 B */
    int8_t   photo_grid[A9CLUT_P3_GRID_BRANCH_BYTES];   /* 1215 B */
    int8_t   live_grid[A9CLUT_P3_GRID_BRANCH_BYTES];    /* 1215 B */
    uint16_t strength;                      /* 10..100 */
    uint8_t  has_grid;                      /* 0 or 1 */
    /* Nonzero: CC1, Block13 and Gamma store the authored endpoint. Both grids
     * are already at strength, which records the actual requested value.
     * Reuses the prior pad byte to keep the host/CP layout unchanged. */
    uint8_t  deferred_strength;
    /* [photo/live][row][lo/hi] of the rounded, materialized matrix family. */
    uint16_t matrix_domain[2][3][2];
} a9clut_bank_payload;

/* Complete photo and live ST endpoints. Never substitute zero-filled fields
 * for unknown calibration. Each ST Gamma curve declares its own native sample
 * grid. The experimental CP has no complete reference yet. */
typedef struct {
    int16_t  photo_cc1[24];
    int16_t  live_cc1[24];
    int16_t  photo_blk13[3 * 16 * 6];
    int16_t  live_blk13[3 * 16 * 6];
    uint32_t photo_gamma_y[7][129];
    uint32_t live_gamma_y[129];
    uint8_t  photo_divisions[7][12];
    uint8_t  live_divisions[12];
    /* Independent stock words +0x220/+0x224; seven photo columns then live. */
    uint32_t gamma_input_bounds[8][2];
} a9clut_st_baseline;

/* Validate a P3 envelope (magic, ABI, lengths, header & payload CRCs). Returns 0 on OK. */
int32_t a9clut_p3_validate(const uint8_t *env, uint32_t env_bytes);

/* Compute clamped effective 8 native Creative Look adjustments from P3 defaults + delta[8]. */
void a9clut_compute_effective_adj(const int16_t defaults[8], const int16_t delta[8],
                                  int16_t out_adj[8]);

/* Applied scalar values: blend from factory-reset A9M3 ST to the editor's
 * clamped target. This is an A9M3 rule; the A7M4 P6 function body is unknown.
 * settings must have passed p6_settings_valid (10..100 in steps of 10). */
void a9clut_still_adj(const int16_t defaults[8], const p6_settings *settings,
                      int16_t out_adj[8]);

/* Materialize a validated P3 envelope into a CP-ready a9clut_bank_payload with
 * strength (10..100) interpolation against a complete ST reference. A NULL
 * reference is allowed only for 100%; other strengths return NOT_READY.
 * Blended gamma is monotone. All eight records carry the A9M3 tail word 2. */
int32_t a9clut_materialize_bank(const uint8_t *env, uint32_t env_bytes,
                                const a9clut_st_baseline *base,
                                uint16_t strength,
                                a9clut_bank_payload *out);

/* Derive one live Gamma record using the observed factory record as the weak
 * endpoint. The output must be disjoint from both inputs. Returns 1 on
 * success, or 0 without writing output for an unsupported record/strength.
 * At 100% the factory input is unused and the authored bytes are preserved. */
int a9clut_mix_live_gamma_record(uint8_t out[A9CLUT_CP_GAMMA_REC_BYTES],
                                 const uint8_t factory[A9CLUT_CP_GAMMA_REC_BYTES],
                                 const uint8_t authored[A9CLUT_CP_GAMMA_REC_BYTES],
                                 uint16_t strength);

int a9clut_mix_photo_gamma_record(uint8_t *out, const uint8_t *factory,
                                  const uint8_t *authored, uint16_t strength, unsigned column);

int a9clut_mix_raw_cc1(int16_t out[24], const int16_t factory[24],
                         const int16_t authored[24], uint16_t strength);
#ifdef A9CLUT_PHOTO_TASKS
int a9clut_mix_photo_cc1(int16_t out[24], const int16_t factory[24],
                         const int16_t authored[24], uint16_t strength);
/* author is the validated, immutable endpoint of a published bank. */
int a9clut_mix_photo_matrix(const int16_t *factory, unsigned terms, const int16_t author[288],
                            const uint16_t d[3], unsigned group, uint16_t strength,
                            const int16_t observed[27], int16_t out[27]);
#endif

int a9clut_mix_observed_matrix(int16_t out[27], const int16_t observed[27],
                               const int16_t authored[288], const uint16_t diagonal[3],
                               unsigned group, uint16_t strength);

/* Expand all three endpoints only if the frame's actual diagonal is valid
 * for this family. A zero result leaves all 27 output halfwords untouched. */
int a9clut_expand_matrix(const a9clut_bank_payload *p, uint32_t live, uint32_t group,
                         const uint16_t diagonal[3], int16_t out[27]);

#ifdef A9CLUT_EVF_MATRIX_FAMILY
/* Private scratch is usable only on success. The caller supplies the
 * resolved native family for this invocation, before endpoint weighting. */
int a9clut_build_live_matrix_groups(const a9clut_bank_payload *bank, const int16_t *factory,
                                    unsigned terms, const uint16_t d[3], int16_t groups[16][27]);
#endif

#endif /* A9CLUT_P6_BLEND_H */
