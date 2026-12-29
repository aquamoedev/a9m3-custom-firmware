/* SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Arcane Lantern (https://github.com/ArcaneLantern)
 * Auto-derived from verified ILCE-9M3 4.00 Movie Settings (Screen 0x00, Key 0x23).
 * 10 target 4K Record Setting leaves (0x2D..0x3C), 12 4:2:2-only OG option aliases
 * (0x1439..0x1444), 9 UXC labels (0x0200AB88..0x0200AB90), and 16 valid 4:2:2 10bit
 * Format x Rate x Bitrate tuples (HS/S/S-I 4K x NTSC 59.94p/29.97p/24p & PAL 50p/25p).
 */
#ifndef A9OG_AP_TABLES_H
#define A9OG_AP_TABLES_H

#include <stdint.h>
#include "og_proto.h"

#define A9OG_ALIAS_COUNT 12u
#define A9OG_TUPLE_COUNT 16u
#define A9OG_OPT_FIRST   0x1439u
#define A9OG_OPT_LAST    0x1444u

typedef struct {
    uint16_t leaf_key;     /* 0x2D..0x3C */
    uint16_t source_id;    /* stock 4:2:2 option ID (0xC6..0xF9) */
    uint16_t og_id;        /* OG option ID (0x1439..0x1444) */
    uint16_t stock_raw;    /* stock record setting raw value */
    uint32_t label_res_id; /* 0x0200AB88..0x0200AB90 */
    uint32_t stock_opt_va; /* stock 0xB0-byte option record RVA in appFw.so */
} a9og_alias_entry_t;

typedef struct {
    uint8_t  file_fmt;     /* 6=HS 4K, 7=S 4K, 9=S-I 4K */
    uint8_t  raw_frame;    /* 0=59.94, 1=50, 2=29.97, 3=25, 4=23.98 (24p) */
    uint8_t  pal;          /* 0=NTSC, 1=PAL */
    uint8_t  ss_profile;   /* 0x6F (8c0/820) or 0x70 (7e2) */
    uint16_t leaf_key;     /* 0x2D..0x3C */
    uint16_t source_id;    /* stock 4:2:2 option ID */
    uint16_t og_id;        /* OG option ID */
    uint16_t cp_drive;     /* 0x08C0 (24p), 0x0820 (25/30/50p), or 0x07E2 (NTSC 60p) */
    uint8_t  stock_raw;    /* stock Record Setting raw */
    uint8_t  mpr_vpc;      /* libmpr g_videoParamComb index in {2, 7, 9} (4:2:2 10bit) */
    uint8_t  mpr_quality;  /* libmpr derived VQuality */
    uint8_t  mpr_frame;    /* libmpr frame code in {0, 2, 3, 5, 7} */
} a9og_tuple_entry_t;

static const a9og_alias_entry_t a9og_aliases[A9OG_ALIAS_COUNT] = {
    /* XAVC HS 4K 59.94p / 50p (leaf 0x2D) */
    { 0x2du, 0xc6u, 0x1439u,  8u, 0x0200ab88u, 0x053ff258u }, /* 200M 4:2:2 10bit OG */
    { 0x2du, 0xc8u, 0x143au, 16u, 0x0200ab89u, 0x053ff3b8u }, /* 100M 4:2:2 10bit OG */
    /* XAVC HS 4K 24p (23.98p) NTSC (leaf 0x2E) */
    { 0x2eu, 0xccu, 0x143bu, 16u, 0x0200ab89u, 0x053f0260u }, /* 100M 4:2:2 10bit OG */
    { 0x2eu, 0xceu, 0x143cu, 23u, 0x0200ab8au, 0x053f03c0u }, /* 50M 4:2:2 10bit OG  */
    /* XAVC S 4K 59.94p / 50p (leaf 0x30), 29.97p / 25p (0x31), 24p NTSC (0x32) */
    { 0x30u, 0xd5u, 0x143du,  8u, 0x0200ab88u, 0x053fbd58u }, /* 200M 4:2:2 10bit OG */
    { 0x31u, 0xd8u, 0x143eu, 14u, 0x0200ab8bu, 0x053fba98u }, /* 140M 4:2:2 10bit OG */
    { 0x32u, 0xdcu, 0x143fu, 16u, 0x0200ab89u, 0x053ecc28u }, /* 100M 4:2:2 10bit OG */
    /* XAVC S-I 4K 59.94p / 50p / 29.97p / 25p / 24p NTSC (leaves 0x38..0x3C) */
    { 0x38u, 0xf1u, 0x1440u,  0u, 0x0200ab8cu, 0x053f5440u }, /* 600M 4:2:2 10bit OG */
    { 0x39u, 0xf3u, 0x1441u,  1u, 0x0200ab8du, 0x053f52e0u }, /* 500M 4:2:2 10bit OG */
    { 0x3au, 0xf5u, 0x1442u,  3u, 0x0200ab8eu, 0x053f5180u }, /* 300M 4:2:2 10bit OG */
    { 0x3bu, 0xf7u, 0x1443u,  5u, 0x0200ab8fu, 0x053f5020u }, /* 250M 4:2:2 10bit OG */
    { 0x3cu, 0xf9u, 0x1444u,  6u, 0x0200ab90u, 0x053f4ec0u }, /* 240M 4:2:2 10bit OG */
};

static const a9og_tuple_entry_t a9og_tuples[A9OG_TUPLE_COUNT] = {
    /* XAVC HS 4K (ff=6, vpc=7) */
    {  6u, 0u, 0u, 0x70u, 0x2du, 0xc6u, 0x1439u, 0x07e2u,  8u, 7u, 22u, 7u }, /* NTSC 59.94p 200M 4:2:2 */
    {  6u, 0u, 0u, 0x70u, 0x2du, 0xc8u, 0x143au, 0x07e2u, 16u, 7u, 12u, 7u }, /* NTSC 59.94p 100M 4:2:2 */
    {  6u, 1u, 1u, 0x6fu, 0x2du, 0xc6u, 0x1439u, 0x0820u,  8u, 7u, 22u, 5u }, /* PAL  50p    200M 4:2:2 */
    {  6u, 1u, 1u, 0x6fu, 0x2du, 0xc8u, 0x143au, 0x0820u, 16u, 7u, 12u, 5u }, /* PAL  50p    100M 4:2:2 */
    {  6u, 4u, 0u, 0x6fu, 0x2eu, 0xccu, 0x143bu, 0x08c0u, 16u, 7u, 12u, 0u }, /* NTSC 24p    100M 4:2:2 */
    {  6u, 4u, 0u, 0x6fu, 0x2eu, 0xceu, 0x143cu, 0x08c0u, 23u, 7u, 14u, 0u }, /* NTSC 24p     50M 4:2:2 */
    /* XAVC S 4K (ff=7, vpc=2) */
    {  7u, 0u, 0u, 0x70u, 0x30u, 0xd5u, 0x143du, 0x07e2u,  8u, 2u, 22u, 7u }, /* NTSC 59.94p 200M 4:2:2 */
    {  7u, 1u, 1u, 0x6fu, 0x30u, 0xd5u, 0x143du, 0x0820u,  8u, 2u, 22u, 5u }, /* PAL  50p    200M 4:2:2 */
    {  7u, 2u, 0u, 0x6fu, 0x31u, 0xd8u, 0x143eu, 0x0820u, 14u, 2u, 37u, 3u }, /* NTSC 29.97p 140M 4:2:2 */
    {  7u, 3u, 1u, 0x6fu, 0x31u, 0xd8u, 0x143eu, 0x0820u, 14u, 2u, 37u, 2u }, /* PAL  25p    140M 4:2:2 */
    {  7u, 4u, 0u, 0x6fu, 0x32u, 0xdcu, 0x143fu, 0x08c0u, 16u, 2u, 12u, 0u }, /* NTSC 24p    100M 4:2:2 */
    /* XAVC S-I 4K (ff=9, vpc=9) */
    {  9u, 0u, 0u, 0x70u, 0x38u, 0xf1u, 0x1440u, 0x07e2u,  0u, 9u, 17u, 7u }, /* NTSC 59.94p 600M 4:2:2 */
    {  9u, 1u, 1u, 0x6fu, 0x39u, 0xf3u, 0x1441u, 0x0820u,  1u, 9u, 19u, 5u }, /* PAL  50p    500M 4:2:2 */
    {  9u, 2u, 0u, 0x6fu, 0x3au, 0xf5u, 0x1442u, 0x0820u,  3u, 9u, 16u, 3u }, /* NTSC 29.97p 300M 4:2:2 */
    {  9u, 3u, 1u, 0x6fu, 0x3bu, 0xf7u, 0x1443u, 0x0820u,  5u, 9u, 20u, 2u }, /* PAL  25p    250M 4:2:2 */
    {  9u, 4u, 0u, 0x6fu, 0x3cu, 0xf9u, 0x1444u, 0x08c0u,  6u, 9u, 15u, 0u }, /* NTSC 24p    240M 4:2:2 */
};

#endif /* A9OG_AP_TABLES_H */
