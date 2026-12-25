#include "og_engine.h"

/* ============================================================================
 * Sony ILCE-9M3 (4.00) CP Immutable Open Gate Start-Set Tables (.rodata / CLUT_RX)
 *
 * Provenance & License Notice (GNU GPL v3 + section 7):
 *   The 97-register 114-block 1:1 DFE Start-Set payload for mode code 0x6f
 *   (a9og_ss_6f_pre_recs[18] & a9og_ss_6f_post_recs[22]) is based on Arcane
 *   Lantern's work (Copyright (C) 2026 Arcane Lantern,
 *   https://github.com/ArcaneLantern , a9iii-open-gate-test Kit 0.14
 *   startsettallaf_a9m3_v1, GPL-3.0-only with section 7 additional terms),
 *   cross-verified against local ILCE-9M3 fw 4.00 stock suffixes (0xfccc34 &
 *   0xfcccf4) and relocated into static CLUT_RX .rodata (no 0xff2780 reuse,
 *   no Seg 2 RO mutation).
 *
 *   The reserved 0x70 (0xfcc0d0, 4K 50p/59.94p 2/3 DFE) descriptor slot
 *   mirrors stock 0xfcc0d0 pointers and remains gated OFF (a9og_ss_70_ready=0)
 *   until hardware qualification of the 0x7e0 114-block 2/3 DFE set completes.
 * ============================================================================ */

#define A9OG_STOCK_6F_STOP_DESC  0x00FCC764u
#define A9OG_STOCK_6F_REL_DESC   0x00FCC770u

#define A9OG_STOCK_70_STOP_DESC  0x00FCCDB4u
#define A9OG_STOCK_70_REL_DESC   0x00FCCDC0u
#define A9OG_STOCK_70_PRE_DESC   0x00FCCDCCu
#define A9OG_STOCK_70_POST_DESC  0x00FCCDD8u

/* 18 x 32 B = 576 B (12 full-height input records + 6 stock 0xfccc34 records) */
__attribute__((aligned(32)))
static const uint32_t a9og_ss_6f_pre_recs[18][8] = {
    { 0x00001511u, 0x80030000u, 0x0005d96fu, 0x00066c7fu, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x988c8b88u, 0xae3faba3u, 0x00071800u, 0x00000038u, 0xfffac000u, 0x00000004u, 0x00000071u, 0x00000070u },
    { 0xd4d3bcbbu, 0xae3febeau, 0x00000071u, 0xfe82d000u, 0x00000071u, 0xfe82d000u, 0x00000071u, 0x000000e3u },
    { 0x00fdf3ecu, 0xae070000u, 0xfe82dc00u, 0x00000071u, 0xfe82d000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x918d8988u, 0xa15f0099u, 0x00e406c4u, 0x000000e4u, 0x00e306c2u, 0x00e306c2u, 0x00000340u, 0x00000000u },
    { 0x110d0908u, 0xa1bf8819u, 0x00e406c4u, 0x000000e4u, 0x00e306c2u, 0x00e306c2u, 0x00000340u, 0x039006c3u },
    { 0x00918d89u, 0xa1870000u, 0x00000390u, 0x038f06c2u, 0x038f06c2u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x110d0908u, 0xa1cf0000u, 0x039006c3u, 0x00000390u, 0x038f06c2u, 0x038f06c2u, 0x00000000u, 0x00000000u },
    { 0x000000c4u, 0xa0010000u, 0x00710071u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0xa98f8c88u, 0xa23faeadu, 0x00290071u, 0x12b30000u, 0x12b30000u, 0x000012b4u, 0x00020800u, 0x0bff1007u },
    { 0x0000b0afu, 0xa2030000u, 0x17ff1006u, 0x0bff1007u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x8b898583u, 0xa51f008du, 0x10050026u, 0x10050026u, 0x10050026u, 0x10050026u, 0x0fe50046u, 0x00000000u },
    /* Stock 6 pre-process start records (identical to cpapp-b.bin @ 0xfccc34) */
    { 0x00000080u, 0xae010000u, 0x00000003u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00000084u, 0xa2010000u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00000084u, 0xa1810000u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00000004u, 0xa1c10000u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00000084u, 0xa1410000u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00000004u, 0xa1810000u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u }
};

/* 22 x 32 B = 704 B (16 full-height output records + 6 stock 0xfcccf4 records) */
__attribute__((aligned(32)))
static const uint32_t a9og_ss_6f_post_recs[22][8] = {
    { 0x0000c888u, 0xa1030000u, 0x01490074u, 0x01491011u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x0000c646u, 0xab030000u, 0x017f0071u, 0x02ff0eb1u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x000000c5u, 0xab410000u, 0x000b2f8fu, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00ebe8e6u, 0xaf070000u, 0x00000004u, 0x00070000u, 0x00000071u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x0000002bu, 0xaf410000u, 0x00001007u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x8f8d8b88u, 0xa2bf9998u, 0x0392100eu, 0x02ff1007u, 0x02ff1007u, 0x02fc1007u, 0x038f100eu, 0x038a100eu },
    { 0xc1ad9b9au, 0xa2bfcbc4u, 0x03561008u, 0x03401007u, 0x02fc1007u, 0x00000000u, 0x10070000u, 0x03011007u },
    { 0x000000d1u, 0xa8410000u, 0x0fe20001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00000502u, 0xa8830000u, 0x10081800u, 0x10081800u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x8f8d8b88u, 0xa27f9998u, 0x01c80073u, 0x017f0071u, 0x017f0071u, 0x017f0071u, 0x01c40073u, 0x01bf0073u },
    { 0x0000009au, 0xa2410000u, 0x01bb0073u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x0d0c0b08u, 0xa33f100fu, 0x03db107au, 0x017f0071u, 0x00000072u, 0x02ff1079u, 0x017f0071u, 0x00000072u },
    { 0x8c8b8811u, 0xa33f8f8du, 0x02ff1079u, 0x015c1079u, 0x00690071u, 0x000a0072u, 0x00691079u, 0x00390071u },
    { 0x00989190u, 0xa3070000u, 0x000a0072u, 0x00691079u, 0x10780070u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00000005u, 0xa6410000u, 0x00710002u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00000082u, 0xa8010000u, 0x10081800u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    /* Stock 6 post-process start records (identical to cpapp-b.bin @ 0xfcccf4) */
    { 0x00000484u, 0xa3030000u, 0x00000001u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00000084u, 0xa2410000u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00000084u, 0xa2810000u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x000000e0u, 0xaf010000u, 0x00000003u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x00000020u, 0xaf410000u, 0x00000003u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u },
    { 0x0000c484u, 0xa1030000u, 0x00000001u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u }
};

static const a9og_ss_desc_t a9og_ss_6f_pre_desc = {
    .buf_va       = (uint32_t)(uintptr_t)a9og_ss_6f_pre_recs,
    .byte_len     = (uint32_t)sizeof(a9og_ss_6f_pre_recs),
    .record_count = 18u
};

static const a9og_ss_desc_t a9og_ss_6f_post_desc = {
    .buf_va       = (uint32_t)(uintptr_t)a9og_ss_6f_post_recs,
    .byte_len     = (uint32_t)sizeof(a9og_ss_6f_post_recs),
    .record_count = 22u
};

/* Shared by both 4K 3:2 (3840x2560) and 5.7K 3:2 (5760x3840) on 0x8c0 */
const a9og_ss_bundle_t a9og_ss_6f_114_bundle = {
    .stop_desc    = A9OG_STOCK_6F_STOP_DESC,
    .release_desc = A9OG_STOCK_6F_REL_DESC,
    .pre_desc     = (uint32_t)(uintptr_t)&a9og_ss_6f_pre_desc,
    .post_desc    = (uint32_t)(uintptr_t)&a9og_ss_6f_post_desc
};

/* Reserved 0x70 (4K 50p/59.94p, 0x7e0) bundle slot: mirrors stock 0xfcc0d0
 * until 114-block 2/3 DFE records are hardware-qualified. */
const a9og_ss_bundle_t a9og_ss_70_reserved_bundle = {
    .stop_desc    = A9OG_STOCK_70_STOP_DESC,
    .release_desc = A9OG_STOCK_70_REL_DESC,
    .pre_desc     = A9OG_STOCK_70_PRE_DESC,
    .post_desc    = A9OG_STOCK_70_POST_DESC
};

const uint8_t a9og_ss_70_ready = 0u;
