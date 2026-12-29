#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern (https://github.com/ArcaneLantern) — GPL-3.0-only + §7 additional terms preserved
# Copyright (C) 2026 A9M3 Custom Firmware Contributors
"""Stateless height==2560 AV-CAM Open Gate patcher (av-cam.bin -> nflasha3 FAT12).

Zero Sony stock tables are stored verbatim: the 38 A1 rows, 23+15 A2 rows, and
A0 row 3 are reconstructed from stock av-cam.bin plus exact verified deltas and
checked against their Unicorn-certified SHA-256 digests.

Placement (zero interference with Clear ZI [0x46D000..0xBCD6E5) or Escape RW
[0xCB9800..0xDA5128), strictly inside 16 MiB kernel-executable memrsv
[0xffffffc001000000..0xffffffc002000000)):
  - 16 KiB sparse dispatcher + tables appended at EOF 0x00CB9708 (+16 KiB file size)
  - Idempotent 33-insn copier at 0x00000890 (all-zero gap above liro.ko syscall table)
    hooked from entry_pre 0x00000084 copies [0x00CB9708..0x00CBD708) ->
    [0x00FF0000..0x00FF4000) with dc cvau / ic ivau before 0x0002D71C runs Escape RW
  - Header limit @ 0x000001DC lowered from 0xffffffc001fffff8 -> 0xffffffc001fefff8
  - 10 stateless height==2560 AArch64 hooks branch directly to 0x00FF0000..0x00FF0194
    (0 B global mutable state, 0 B stock table mutation!)
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN

STOCK_AVCAM_SIZE = 0x00CB9708
STOCK_AVCAM_SHA256 = "a0b15e2573eff03e57c9d5c976bd99fd1e5b8b6a037c27a3ad338f0f215cfb27"

AV_A0_BASE = 0x003925EC
AV_A1_BASE = 0x0039268C
AV_A1_STRIDE = 144
AV_A2_BASE = 0x003AAA1C
AV_A2_STRIDE = 256

AV_RUNTIME_BASE = 0x00FF0000
AV_BLOB_SIZE = 0x00004000
AV_COPIER_VA = 0x00000890
AV_ENTRY_PRE_CALL_VA = 0x00000084
AV_ENTRY_PRE_TARGET_VA = 0x0002D71C
AV_HEADER_LIMIT_OFF = 0x000001DC
AV_HEADER_LIMIT_OLD = 0xFFFFFFC001FFFFF8
AV_HEADER_LIMIT_NEW = 0xFFFFFFC001FEFFF8
AV_TRAILER_OFF = 0x3FF0
AV_MAGIC = 0x474F3941  # "A9OG" LE

A1_SHA = "e0933b80812a3937887b1dc291e8b9ade60b81237c9903f730aca868533ecf73"
A2_1_SHA = "ccf53c169be675bd1ad85d43d68f8c6cf7366d5d92874a5a6fcb940821da5c9e"
A2_2_SHA = "9cb2a886f01f96e25885c06789d6b701a51c244429a2e140938cef8c21a04b7b"
A0_ROW3_SHA = "7f4ba518130d26ba5d53467ef1e3018b64cf33a6f158b262da265145eff605e7"

# (stock_row_index, [(byte_offset, hex_bytes), ...])
A1_ROW_SPECS = [(3, [(128, '000a')]),
 (4, [(128, '000a')]),
 (5, [(128, '000a')]),
 (6, [(128, '000a')]),
 (7, [(128, '000a')]),
 (8, [(128, '000a')]),
 (9, [(128, '000a')]),
 (24, [(128, '000a')]),
 (26, [(128, '000a')]),
 (28, [(128, '000a')]),
 (37, [(128, '000a')]),
 (40, [(128, '000a')]),
 (108, [(128, '000a')]),
 (109, [(128, '000a')]),
 (112, [(128, '000a')]),
 (113, [(128, '000a')]),
 (114, [(128, '000a')]),
 (141, [(128, '000a')]),
 (160, [(128, '000a')]),
 (161, [(128, '000a')]),
 (164, [(128, '000a')]),
 (165, [(128, '000a')]),
 (166, [(128, '000a')]),
 (404, [(128, '000a'), (133, '03')]),
 (405, [(128, '000a'), (133, '03')]),
 (406, [(128, '000a')]),
 (408, [(128, '000a')]),
 (431, [(128, '000a')]),
 (433, [(128, '000a')]),
 (443, [(128, '000a'), (133, '03')]),
 (444, [(128, '000a'), (133, '03')]),
 (477, [(128, '000a')]),
 (478, [(128, '000a')]),
 (512, [(128, '000a')]),
 (521, [(128, '000a')]),
 (537, [(128, '000a')]),
 (572, [(128, '000a')]),
 (573, [(128, '000a')])]
A2_BANK1_SPECS = [(3,
  [(6, '000a'),
   (12, '00'),
   (20, '17'),
   (32, '28'),
   (56, '000a'),
   (99, '14'),
   (156, '1e'),
   (158, '3c'),
   (167, '34'),
   (176, '01'),
   (180, 'a2e111'),
   (184, '08'),
   (188, '3025'),
   (192, '06'),
   (196, '596202'),
   (210, 'd207')]),
 (4, [(6, '000a'), (12, '02'), (32, '02'), (56, '000a'), (156, '0f'), (158, '1e'), (210, 'a40f')]),
 (5, [(6, '000a'), (12, '03'), (32, '03'), (56, '000a'), (210, 'c012')]),
 (6,
  [(6, '000a'),
   (12, '05'),
   (20, '1a'),
   (32, '04'),
   (56, '000a'),
   (156, '0c'),
   (158, '18'),
   (180, '682017'),
   (184, '07'),
   (188, 'ae2f'),
   (192, '05'),
   (196, '7419'),
   (210, '8d13')]),
 (7, [(6, '000a'), (12, '02'), (32, '05'), (56, '000a'), (156, '0f'), (158, '1e'), (210, 'a40f')]),
 (8, [(6, '000a'), (12, '03'), (32, '06'), (56, '000a'), (210, 'c012')]),
 (9,
  [(4, '000f000a'),
   (12, '05'),
   (20, '21'),
   (32, '07'),
   (52, '000f'),
   (56, '000a'),
   (76, '8016'),
   (142, '000f7008'),
   (149, '03'),
   (155, '030c'),
   (158, '18'),
   (180, '00970d'),
   (184, '06'),
   (188, '3739'),
   (192, '04'),
   (196, '8fd0'),
   (210, '8d13')]),
 (24,
  [(6, '000a'),
   (12, '00'),
   (24, '01'),
   (28, '01'),
   (32, '0090'),
   (56, '000a'),
   (86, '0000'),
   (146, '0102'),
   (150, '0004'),
   (156, '1e'),
   (158, '3c'),
   (166, '7a340201'),
   (176, '08'),
   (180, 'ae2f00'),
   (188, 'ae2f'),
   (196, 'effa02'),
   (210, 'd207'),
   (250, '01')]),
 (26,
  [(6, '000a00'),
   (12, '02'),
   (20, '18'),
   (24, '01'),
   (28, '01'),
   (32, '6490'),
   (56, '000a'),
   (86, '0000'),
   (99, '13'),
   (146, '0102'),
   (150, '0004'),
   (156, '0f'),
   (158, '1e'),
   (166, '7a330201'),
   (176, '08'),
   (180, '5f2100'),
   (188, '5f21'),
   (196, 'ff15'),
   (210, 'a40f')]),
 (28,
  [(4, '000f000a'),
   (12, '01'),
   (20, '17'),
   (24, '00'),
   (28, '00'),
   (32, '9291'),
   (52, '000f'),
   (56, '000a'),
   (76, '8016'),
   (142, '000f70080001'),
   (150, '0105'),
   (156, '18'),
   (158, '30'),
   (164, '08'),
   (166, '64340100'),
   (176, '01'),
   (180, 'a2e111'),
   (184, '08'),
   (188, '3025'),
   (192, '06'),
   (196, '5962'),
   (210, '6009'),
   (250, '00')]),
 (37,
  [(6, '000a'),
   (12, '01'),
   (20, '15'),
   (32, '01'),
   (56, '000a'),
   (156, '18'),
   (158, '30'),
   (176, '08'),
   (180, 'ae2f00'),
   (184, '08'),
   (188, 'ae2f'),
   (192, '06'),
   (196, 'effa02'),
   (210, '6009'),
   (250, '01')]),
 (40, [(6, '000a'), (12, '03'), (32, '65'), (56, '000a'), (210, 'c012')]),
 (108,
  [(6, '000a'),
   (12, '00'),
   (20, '09'),
   (32, 'f0'),
   (56, '000a'),
   (86, '0005'),
   (210, 'e903c0d401'),
   (239, '00')]),
 (109,
  [(4, '000f000a'),
   (12, '01'),
   (20, '0b'),
   (32, 'f1'),
   (52, '000f'),
   (56, '000a'),
   (76, '8016'),
   (86, '0005'),
   (93, 'd099'),
   (99, '12'),
   (142, '000f7008'),
   (167, '34'),
   (208, '09'),
   (210, '0100640000'),
   (250, '0c')]),
 (112, [(6, '000a'), (12, '02'), (20, '0c'), (32, 'f4'), (56, '000a'), (86, '0005'), (210, 'e90360ea')]),
 (113, [(6, '000a'), (12, '03'), (20, '0d'), (32, 'f5'), (56, '000a'), (86, '0005'), (210, '01003200')]),
 (114,
  [(6, '000a'),
   (12, '05'),
   (20, '0e'),
   (32, 'f6'),
   (56, '000a'),
   (86, '0005'),
   (93, '50f5'),
   (99, '14'),
   (208, '0b'),
   (212, '80bb'),
   (250, '0a')]),
 (141,
  [(6, '000a'),
   (12, '05'),
   (20, '1a'),
   (32, 'cf'),
   (56, '000a'),
   (86, '0000'),
   (99, '13'),
   (139, '0000'),
   (156, '0c'),
   (158, '18'),
   (167, '33'),
   (176, '00'),
   (180, '682017'),
   (184, '07'),
   (188, 'ae2f'),
   (192, '05'),
   (196, 'effa'),
   (210, '8d13')]),
 (160,
  [(6, '000a'),
   (12, '00'),
   (20, '09'),
   (32, '90'),
   (56, '000a'),
   (86, '0005'),
   (210, 'e903c0d401'),
   (239, '00')]),
 (161,
  [(4, '000f000a'),
   (12, '01'),
   (20, '0b'),
   (32, '91'),
   (52, '000f'),
   (56, '000a'),
   (76, '8016'),
   (86, '0005'),
   (93, 'd099'),
   (142, '000f7008'),
   (167, '34'),
   (208, '09'),
   (210, '0100640000'),
   (250, '0c')]),
 (164, [(6, '000a'), (12, '02'), (20, '0c'), (32, '94'), (56, '000a'), (86, '0005'), (210, 'e90360ea')]),
 (165, [(6, '000a'), (12, '03'), (20, '0d'), (32, '95'), (56, '000a'), (86, '0005'), (210, '01003200')]),
 (166,
  [(6, '000a'),
   (12, '05'),
   (20, '0e'),
   (32, '96'),
   (56, '000a'),
   (86, '0005'),
   (93, '50f5'),
   (99, '14'),
   (208, '0b'),
   (212, '80bb'),
   (250, '0a')])]
A2_BANK2_SPECS = [(404,
  [(6, '000a'),
   (12, '00'),
   (24, '01'),
   (28, '01'),
   (32, '7e8c'),
   (56, '000a'),
   (95, '14'),
   (140, '000a0102'),
   (146, '0004'),
   (152, '3c'),
   (154, '3c'),
   (157, '0499'),
   (160, '0201'),
   (206, 'a40f')]),
 (405,
  [(6, '000a'),
   (12, '01'),
   (32, '7f'),
   (56, '000a'),
   (95, '13'),
   (140, '000a'),
   (145, '03'),
   (151, '0330'),
   (154, '30'),
   (200, '00'),
   (204, '00'),
   (206, 'c012')]),
 (406,
  [(6, '000a'),
   (12, '05'),
   (32, '468d'),
   (56, '000a'),
   (140, '000a'),
   (145, '03'),
   (151, '0318'),
   (154, '18'),
   (158, '96'),
   (200, '00'),
   (204, '00'),
   (206, '1a27')]),
 (408, [(6, '000a'), (12, '05'), (32, '70'), (56, '000a'), (140, '000a'), (206, '1a27')]),
 (431,
  [(6, '000a00'),
   (12, '00'),
   (20, '17'),
   (24, '00'),
   (32, 'a88d'),
   (56, '000a'),
   (86, '0000'),
   (95, '13'),
   (140, '000a'),
   (143, '01'),
   (145, '04'),
   (151, '043c'),
   (154, '3c'),
   (157, '0299'),
   (160, '01'),
   (172, '01'),
   (176, 'a2e111'),
   (184, '2426'),
   (192, '5962'),
   (200, '80'),
   (204, '01'),
   (206, 'a40f')]),
 (433,
  [(6, '000a'),
   (12, '01'),
   (28, '01'),
   (32, 'a98d'),
   (56, '000a'),
   (140, '000a01'),
   (146, '0004'),
   (152, '30'),
   (154, '30'),
   (157, '02'),
   (161, '01'),
   (206, 'c012')]),
 (443,
  [(5, '0f000a00'),
   (12, '00'),
   (24, '01'),
   (32, '8a8c'),
   (53, '0f'),
   (56, '000a'),
   (76, '8016'),
   (86, '0000'),
   (95, '14'),
   (139, '0f000a'),
   (143, '02'),
   (152, '3c'),
   (154, '3c'),
   (157, '0499'),
   (160, '02'),
   (206, 'a40f'),
   (250, '12')]),
 (444,
  [(6, '000a'),
   (12, '01'),
   (32, '8b'),
   (56, '000a'),
   (95, '13'),
   (140, '000a'),
   (145, '03'),
   (151, '0330'),
   (154, '30'),
   (200, '00'),
   (204, '00'),
   (206, 'c012')]),
 (477,
  [(6, '000a00'),
   (12, '00'),
   (32, 'bc'),
   (56, '000a'),
   (86, '0000'),
   (95, '13'),
   (140, '000a'),
   (152, '3c'),
   (154, '3c'),
   (206, 'a40f')]),
 (478,
  [(6, '000a'),
   (12, '01'),
   (32, 'bd'),
   (56, '000a'),
   (140, '000a'),
   (152, '30'),
   (154, '30'),
   (206, 'c012')]),
 (512, [(6, '000a'), (12, '05'), (32, '73'), (56, '000a'), (140, '000a'), (206, '1a27')]),
 (521, [(6, '000a'), (12, '05'), (32, '72'), (56, '000a'), (140, '000a'), (206, '1a27')]),
 (537,
  [(4, '000f000a'),
   (24, '01'),
   (28, '01'),
   (32, '498d'),
   (52, '000f'),
   (56, '000a'),
   (76, '8016'),
   (138, '000f000a0102'),
   (146, '0004'),
   (156, '0804'),
   (160, '0201')]),
 (572,
  [(6, '000a00'),
   (12, '00'),
   (20, '1f'),
   (24, '00'),
   (32, 'ac8d'),
   (56, '000a'),
   (86, '0000'),
   (95, '13'),
   (140, '000a'),
   (143, '01'),
   (145, '04'),
   (151, '043c'),
   (154, '3c'),
   (157, '0299'),
   (160, '01'),
   (172, '00'),
   (176, 'a2e111'),
   (200, '80'),
   (204, '01'),
   (206, 'a40f')]),
 (573,
  [(6, '000a'),
   (12, '01'),
   (32, 'ad'),
   (56, '000a'),
   (140, '000a'),
   (152, '30'),
   (154, '30'),
   (206, 'c012')])]

# 10 stateless height==2560 hooks rebased cleanly to AV_RUNTIME_BASE (0x00FF0000)
# Layout inside 0x00FF0000..0x00FF4000:
#   +0x0400: A1 (5472 B)
#   +0x1960: A2_bank1 (5892 B = 23*256 + 4B sentinel 25)
#   +0x3064: A2_bank2 (3844 B = 15*256 + 4B sentinel 25)
#   +0x3F68: A0_row3 (16 B)
#   +0x3FF0: 16 B magic trailer
AV_HOOK_SPECS = [
    (0x002234F0, "52321a91", 0x0000,
     "add x18,x18,#0x68c; cmp w15,#3840; b.ne done; cmp w17,#2560; b.ne done; "
     "mov x0,#0; adrp x18,#0x00FF0000; add x18,x18,#0x400; done: b 0x002234F4"),
    (0x0022360C, "1fc40af1", 0x0024,
     "cmp w15,#3840; b.ne normal; cmp w17,#2560; b.ne normal; cmp x0,#38; b 0x00223610; "
     "normal: cmp x0,#0x2b1; b 0x00223610"),
    (0x00223618, "fd7b4aa9", 0x0044,
     "cmn w0,#1; b.eq finish; cmp w15,#3840; b.ne finish; cmp w17,#2560; b.ne finish; "
     "orr w0,w0,#0x400; finish: ldp x29,x30,[sp,#0xa0]; b 0x0022361C"),
    (0x0021C2F4, "fa26a89b", 0x0068,
     "cmp w23,#0x400; b.lo orig; cmp w23,#0x426; b.hs orig; sub w23,w23,#0x400; "
     "adrp x9,#0x00FF0000; add x9,x9,#0x400; orig: umaddl x26,w23,w8,x9; b 0x0021C2F8"),
    (0x002233B0, "6826a89b", 0x008C,
     "cmp w19,#0x400; b.lo orig; cmp w19,#0x426; b.hs orig; sub w19,w19,#0x400; "
     "adrp x9,#0x00FF0000; add x9,x9,#0x400; orig: umaddl x8,w19,w8,x9; b 0x002233B4"),
    (0x00223768, "6b712891", 0x00B0,
     "add x11,x11,#2588; ldrh w14,[x21,#8]; cmp w14,#3840; b.ne done; "
     "ldrh w14,[x21,#10]; cmp w14,#2560; b.ne done; "
     "adrp x11,#0x00FF1000; add x11,x11,#0x960; done: b 0x0022376C"),
    (0x0022370C, "6b710091", 0x00D8,
     "add x11,x11,#28; ldrh w14,[x21,#8]; cmp w14,#3840; b.ne done; "
     "ldrh w14,[x21,#10]; cmp w14,#2560; b.ne done; "
     "adrp x11,#0x00FF3000; add x11,x11,#0x64; done: b 0x00223710"),
    (0x0021B400, "29b11791", 0x0100,
     "add x9,x9,#0x5ec; cmp w26,#3; b.ne done; ldrh w12,[x20,#8]; cmp w12,#3840; b.ne done; "
     "ldrh w12,[x20,#10]; cmp w12,#2560; b.ne done; "
     "adrp x9,#0x00FF3000; add x9,x9,#0xF38; done: b 0x0021B404"),
    (0x0021B44C, "f7b21791", 0x0130,
     "add x23,x23,#0x5ec; cmp w26,#3; b.ne done; ldrh w12,[x20,#8]; cmp w12,#3840; b.ne done; "
     "ldrh w12,[x20,#10]; cmp w12,#2560; b.ne done; "
     "adrp x23,#0x00FF3000; add x23,x23,#0xF38; done: b 0x0021B450"),
    (0x001973A0, "ffc300d1", 0x0160,
     "ldrb w8,[x0,#0xb9]; cmp w8,#1; b.ne native; ldrh w8,[x0,#0xa0]; cmp w8,#3840; b.ne native; "
     "ldrh w8,[x0,#0xa2]; cmp w8,#2560; b.ne native; mov w0,#23; ret; "
     "native: sub sp,sp,#0x30; b 0x001973A4"),
]

AV_COPIER_ASM = """
    adrp x0, #0x00000000
    adrp x1, #0x00FF0000
    adrp x2, #0x00CB9000
    add  x2, x2, #0x708
    add  x5, x2, #3, lsl #12
    add  x5, x5, #0xFF0
    ldp  x6, x7, [x5]
    ldr  x4, Lexp_lo
    cmp  x6, x4
    b.ne Lskip
    ldr  x4, Lexp_hi
    cmp  x7, x4
    b.ne Lskip
    mov  x3, #0x4000
    mov  x5, x1
Lcopy:
    ldp  x6, x7, [x2], #16
    stp  x6, x7, [x5], #16
    subs x3, x3, #16
    b.ne Lcopy
    mov  x5, x1
    mov  x3, #0x4000
Ldc:
    dc   cvau, x5
    add  x5, x5, #64
    subs x3, x3, #64
    b.ne Ldc
    dsb  ish
    mov  x5, x1
    mov  x3, #0x4000
Lic:
    ic   ivau, x5
    add  x5, x5, #64
    subs x3, x3, #64
    b.ne Lic
    dsb  ish
    isb
Lskip:
    b    0x0002D71C
    .balign 8
Lexp_lo:
    .quad {exp_lo:#018x}
Lexp_hi:
    .quad {exp_hi:#018x}
"""


def _encode_a64_branch(src: int, dst: int, link: bool) -> bytes:
    delta = dst - src
    if delta & 3 or not (-(1 << 27) <= delta < (1 << 27)):
        raise ValueError(f"A64 branch out of range: {src:#x} -> {dst:#x}")
    op = 0x94000000 if link else 0x14000000
    return struct.pack("<I", op | ((delta >> 2) & 0x03FFFFFF))


def _build_rows(stock: bytes, base: int, stride: int, specs: list[tuple[int, list[tuple[int, str]]]]) -> bytearray:
    out = bytearray()
    for idx, runs in specs:
        row = bytearray(stock[base + idx * stride : base + (idx + 1) * stride])
        for off, hx in runs:
            b = bytes.fromhex(hx)
            row[off:off + len(b)] = b
        out.extend(row)
    return out


def build_avcam_og(stock_av: bytes) -> tuple[bytes, dict]:
    """Return patched av-cam.bin bytes (0x00CBD708 B) and verification metadata."""
    sha_in = hashlib.sha256(stock_av).hexdigest()
    if len(stock_av) != STOCK_AVCAM_SIZE or sha_in != STOCK_AVCAM_SHA256:
        raise ValueError(f"Unexpected stock av-cam.bin: len={len(stock_av):#x} sha={sha_in}")

    ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    blob = bytearray(AV_BLOB_SIZE)

    # 1. Assemble 10 stateless height==2560 stubs into blob[0x0000..0x0400)
    code_end = 0
    for site_va, _orig_hex, stub_off, asm in AV_HOOK_SPECS:
        enc, _ = ks.asm(asm, AV_RUNTIME_BASE + stub_off)
        sb = bytes(enc)
        if stub_off + len(sb) > 0x0400:
            raise ValueError(f"AV stub at +{stub_off:#x} overflows 1 KiB code region")
        if blob[stub_off:stub_off + len(sb)] != bytes(len(sb)):
            raise ValueError(f"AV stub overlap at +{stub_off:#x}")
        blob[stub_off:stub_off + len(sb)] = sb
        code_end = max(code_end, stub_off + len(sb))

    # 2. Reconstruct & SHA-256 verify A1, A2_bank1, A2_bank2, A0_row3
    a1 = _build_rows(stock_av, AV_A1_BASE, AV_A1_STRIDE, A1_ROW_SPECS)
    assert len(a1) == 5472 and hashlib.sha256(a1).hexdigest() == A1_SHA
    blob[0x0400:0x0400 + 5472] = a1

    a2_1 = _build_rows(stock_av, AV_A2_BASE, AV_A2_STRIDE, A2_BANK1_SPECS) + struct.pack("<I", 25)
    assert len(a2_1) == 5892 and hashlib.sha256(a2_1).hexdigest() == A2_1_SHA
    blob[0x1960:0x1960 + 5892] = a2_1

    a2_2 = _build_rows(stock_av, AV_A2_BASE, AV_A2_STRIDE, A2_BANK2_SPECS) + struct.pack("<I", 25)
    assert len(a2_2) == 3844 and hashlib.sha256(a2_2).hexdigest() == A2_2_SHA
    blob[0x3064:0x3064 + 3844] = a2_2

    a0_r3 = stock_av[AV_A0_BASE + 4 * 16 : AV_A0_BASE + 5 * 16]
    assert len(a0_r3) == 16 and hashlib.sha256(a0_r3).hexdigest() == A0_ROW3_SHA
    blob[0x3F68:0x3F78] = a0_r3

    # 3. Write 16-byte idempotency trailer at +0x3FF0
    crc = zlib.crc32(blob[:0x3F78]) & 0xFFFFFFFF
    struct.pack_into("<4I", blob, AV_TRAILER_OFF, AV_MAGIC, 1, 0x3F78, crc)

    # 4. Patch stock av-cam.bin copy + append 16 KiB blob at EOF 0x00CB9708
    out = bytearray(stock_av)

    # 4a. Verify & lower header limit @ 0x01DC
    if struct.unpack_from("<Q", out, AV_HEADER_LIMIT_OFF)[0] != AV_HEADER_LIMIT_OLD:
        raise ValueError("Unexpected AV header limit at 0x01DC")
    struct.pack_into("<Q", out, AV_HEADER_LIMIT_OFF, AV_HEADER_LIMIT_NEW)

    # 4b. Assemble idempotent entry_pre copier into verified zero gap 0x0890..0x09F0
    #     Checks full 128-bit trailer (magic+ver+len+crc) in SOURCE so every fresh
    #     cold/warm/fastboot boot overwrites any bit-rotted stale DRAM at 0x00FF0000!
    exp_lo = AV_MAGIC | (1 << 32)
    exp_hi = 0x3F78 | (crc << 32)
    enc_cp, _ = ks.asm(AV_COPIER_ASM.format(exp_lo=exp_lo, exp_hi=exp_hi), AV_COPIER_VA)
    copier = bytes(enc_cp)
    if AV_COPIER_VA + len(copier) > 0x000009F0:
        raise ValueError(f"AV copier too large: {len(copier)} B")
    if out[AV_COPIER_VA:AV_COPIER_VA + len(copier)] != bytes(len(copier)):
        raise ValueError("AV copier slot 0x0890 is not zero")
    out[AV_COPIER_VA:AV_COPIER_VA + len(copier)] = copier

    # Hook 0x00000084: bl #0x2d71c -> bl #0x890
    if out[AV_ENTRY_PRE_CALL_VA:AV_ENTRY_PRE_CALL_VA + 4] != bytes.fromhex("a6b50094"):
        raise ValueError("Unexpected entry_pre call at 0x00000084")
    out[AV_ENTRY_PRE_CALL_VA:AV_ENTRY_PRE_CALL_VA + 4] = _encode_a64_branch(
        AV_ENTRY_PRE_CALL_VA, AV_COPIER_VA, link=True
    )

    # 4c. Patch 10 stateless height==2560 hook branches -> 0x00FF0000+
    for site_va, orig_hex, stub_off, _asm in AV_HOOK_SPECS:
        orig_b = bytes.fromhex(orig_hex)
        if out[site_va:site_va + 4] != orig_b:
            raise ValueError(f"AV stock mismatch at {site_va:#x}")
        out[site_va:site_va + 4] = _encode_a64_branch(site_va, AV_RUNTIME_BASE + stub_off, link=False)

    # 4d. Append 16 KiB sparse blob at EOF 0x00CB9708
    out.extend(blob)
    out_bytes = bytes(out)
    return out_bytes, {
        "sha256_in": sha_in,
        "sha256_out": hashlib.sha256(out_bytes).hexdigest(),
        "bytes_in": len(stock_av),
        "bytes_out": len(out_bytes),
        "runtime_base": hex(AV_RUNTIME_BASE),
        "blob_size": AV_BLOB_SIZE,
        "copier_va": hex(AV_COPIER_VA),
        "copier_bytes": len(copier),
        "code_bytes": code_end,
        "hooks_patched": len(AV_HOOK_SPECS),
        "stock_tables_unchanged": True,
        "shared_mutable_state_bytes": 0,
    }
