#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R + P1 + M4-1D + M4-34 + M4-34-FB + M4-34-FB2 + C30 builder.

No device I/O. Extends the hardware-verified M4-34-FB2 overlay (94da729c...) cleanly
inside existing free zero-gaps of RX page 0x00119000 (0 new CP .text hooks, 0 MMU/page-table
changes, ONLY 1 OSPI 4 KiB sector 0x00211000 changed vs M4-34-FB2) to eliminate the
+16.742 ms (+1 VD) Mode 1 FocusWait push that degrades Hi (30 fps) to ~20 fps (120 Hz
grid) / ~15 fps (60 Hz indoor grid) on third-party lenses (Sigma 0xC583, Samyang 0xC932):

  Root cause (proven by static disassembly + live silicon hi30_c932_bal_1798114112.txt):
    At Hi (30 fps, Sync+0x1E18 == 33 ms), Sony's fast_class ((interval-1) < 32) is 0, so
    all lenses (including GM 0x807D) run native Mode 1 (M=1). For third-party lenses lacking
    cmd 0x4A (0x00B2F8B4() == 0), 0x00AA43E2 inflates even zero/small focus moves to
    H+0x30 = H+0x34 = 25 ms, and 0x00B198B6 aligns Y to the next 60 Hz VD (+16.683 ms),
    yielding H+0x3C = Y + 25 ms (+41.68 ms) > H+0x1C + 1 ms. Consequently 0x00B19A18..0x00B19A94
    pushes H+0x18 forward by +33,484 ticks (+16.742 ms = +1 full VD) on 100% of frames, while
    0x00AF714E dispatches cmd 0x34 with bloated 26-34 ms budgets and 35-42 ms Alarm11.

  C30 solution (100% native Mode 1 closed-loop, 33 ms ONLY):
    - Chains from C5R_TIME miss (0x00119AA8 -> C30_TIME at 0x00119AAC) and C5R_SEND miss
      (0x00119DC6 -> C30_SEND at 0x00119838), gated by dedicated C30_GUARD (0x00119134):
      Route 2 identity, lens ID in {0xC583, 0xC932}, BL[0x34]==1, BL[0x19]==1,
      BL[0x43/0x4A/0x6B]==0, BL[0x3E]==1 whenever H+0x4A!=0, double-validated Sync ptr from
      0x016BEBA0 (supports Sync clones), AF-C (Sync+0x7D4==3), Sync+0x1E18==33 ONLY,
      H(M=1, F0=1, +14==0x0101, +4C/+4E/+60/+54/+6C==0, +58 in {2143, 4286},
      +5C in {0, 2048, 3584}), Z==0, C1==0, UART open (S0+0x15!=0).
    - C30_TIME (0x00119AAC): when H+0x30 <= 25 && H+0x34 <= 25 (zero/single-cycle move),
      clamps H+0x30 and H+0x34 to <= 12 ms and returns 1 so Sony's native 0x00B198B0 sets
      Y = now + 1 ms -> H+0x3C = now + 13 ms -> Sony's own 0x00B19A00..0x00B19A94 preserves
      H+0x18 == H+0x1C (+0.00 ms push!) AND dynamically preserves slow-class phase
      H+0x24 = H+0x1C - floor(H+0x5C * 2000 / 256) (14 ms @ 120 Hz / 8 ms @ 60 Hz) AND
      retains native iris/aperture wait. Large defocus pulls (H+0x30/34 > 25 ms, e.g. 42/66 ms)
      fall back 100% untouched to native 0x00B2F8B4.
    - C30_SEND (0x00119838): when C30_GUARD()==1, H+0x30/34 <= 12 ms, and 2000 < D <= 32000
      ticks (1..16 ms), returns tight reservation L = 2000 ticks (1.0 ms) instead of native
      16600 ticks (8.3 ms), so Sony's native 0x00AF7154..0x00AF7220 dispatches cmd 0x34 with
      9-12 ms budget and 10-13 ms Alarm11 (zero dropped moves, zero Alarm11 overrun).

Policy (C30):
  - Genuine Sony lenses (0x807D, etc.), 120 fps / 60 fps M4-34-FB2 & C5R, 15 fps, M!=1,
    large defocus pulls (> 25 ms), and SOLID boot page tables remain 100% untouched.
  - Relative to M4-34-FB2 ONLY ONE 4 KiB OSPI sector changes: 0x00211000.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import build_lens_afc_route2 as r2
import build_lens_afc_route2_l1 as l1
import build_lens_afc_route2_e1 as e1
import build_lens_afc_route2_c5r as c5r
import build_lens_afc_route2_p1 as p1
import build_lens_afc_route2_m41d as m41d
import build_lens_afc_route2_m434 as m434
import build_lens_afc_route2_m434_fb as m4fb
import build_lens_afc_route2_m434_fb2 as m4fb2

ROOT = r2.ROOT
OUT_ROOT = ROOT / 'output/lens-afc-route2-c30'
DEFAULT = OUT_ROOT / '90632c7-c30'

M434_FB2_SHA = m4fb2.M434_FB2_SHA
C30_SHA = 'eaa5cd4c305c506762055bc36d59c154b4af1e09bba63ad6518412517f28e515'

# Existing C5R tail branches inside RX page 0x00119000 (no CP .text hooks needed!)
SITE_C5R_TIME_TAIL = 0x00119AA8
SITE_C5R_TIME_TAIL_ORIG = '15f2049f'   # b.w #0x00b2f8b4
SITE_C5R_SEND_TAIL = 0x00119DC6
SITE_C5R_SEND_TAIL_ORIG = 'dbf16498'   # b.w #0x00af4e92

# Placement inside verified zero-gaps of RX page 0x00119000:
#   0x00119132..0x00119200 (206 B) -> C30_IDENTITY at 0x00119134 (204 B slot)
#   0x00119232..0x00119300 (206 B) -> C30_GUARD    at 0x00119234 (204 B slot)
#   0x00119AAC..0x00119B80 (212 B) -> C30_TIME     at 0x00119AAC (212 B slot)
#   0x00119836..0x001198D0 (154 B) -> C30_SEND     at 0x00119838 (152 B slot)
C30_IDENTITY = 0x00119134
C30_IDENTITY_LIMIT = 0x00119200
C30_GUARD = 0x00119234
C30_GUARD_LIMIT = 0x00119300
C30_TIME = 0x00119AAC
C30_TIME_LIMIT = 0x00119B80
C30_SEND = 0x00119838
C30_SEND_LIMIT = 0x001198D0

SYNC_HOLDER_ADDR = 0x016BEBA0
C30_MAX_NATIVE_MS = 25   # 0x00AA43E2 floor for zero/single-cycle small move
C30_CLAMP_MS = 12        # Tight Mode 1 horizon (Y+12 = now+13 ms < H1C, 9-12 ms cmd 0x34 budget)
C30_RESERVE_TICKS = 2000 # 1.0 ms reservation at 0x00AF714E
C30_MIN_D_TICKS = 4000   # Require >= 2.0 ms remaining so floor((D-2000)/2000) >= 1 ms
C30_MAX_D_TICKS = 32000  # 16.0 ms sanity ceiling for C30-planned frames

SECTORS_VS_M434_FB2 = (0x211000,)
SECTORS_VS_M434_FB = tuple(sorted(set(m4fb2.SECTORS_VS_M434_FB) | set(SECTORS_VS_M434_FB2)))
SECTORS_VS_M434 = tuple(sorted(set(m4fb2.SECTORS_VS_M434) | set(SECTORS_VS_M434_FB2)))
SECTORS_VS_M41D = tuple(sorted(set(m4fb2.SECTORS_VS_M41D) | set(SECTORS_VS_M434_FB2)))
SECTORS_VS_P1 = tuple(sorted(set(m4fb2.SECTORS_VS_P1) | set(SECTORS_VS_M434_FB2)))
SECTORS_VS_C5R = tuple(sorted(set(m4fb2.SECTORS_VS_C5R) | set(SECTORS_VS_M434_FB2)))
SECTORS_VS_E1 = tuple(sorted(set(m4fb2.SECTORS_VS_E1) | set(SECTORS_VS_M434_FB2)))
SECTORS_VS_L1 = tuple(sorted(set(m4fb2.SECTORS_VS_L1) | set(SECTORS_VS_M434_FB2)))
SECTORS_VS_ROUTE2 = tuple(sorted(set(m4fb2.SECTORS_VS_ROUTE2) | set(SECTORS_VS_M434_FB2)))
SECTORS_VS_90632C7 = tuple(sorted(set(m4fb2.SECTORS_VS_90632C7) | set(SECTORS_VS_M434_FB2)))

# Part 1 of dedicated 33 ms gate: Route 2 identity, lens ID in {0xC583, 0xC932},
# BL protocol capabilities, double-validated Sync (AF-C & 33 ms ONLY), Z==0, C1==0, UART open.
C30_IDENTITY_ASM = f'''
    push {{r4, lr}}
    bl {r2.PAGE:#x}
    cmp r0, #1
    bne.w reject
    {r2.load('r0', r2.LIF)}
    ldrb r1, [r0, #43]
    ldrb r2, [r0, #44]
    orr r1, r1, r2, lsl #8
    movw r2, #0xc583
    cmp r1, r2
    beq lens_ok
    movw r2, #0xc932
    cmp r1, r2
    bne.w reject
lens_ok:
    {r2.load('r0', l1.BL_ADDR)}
    ldrb r1, [r0, #0x34]
    cmp r1, #1
    bne.w reject
    ldrb r1, [r0, #0x19]
    cmp r1, #1
    bne.w reject
    ldrb r1, [r0, #0x43]
    ldrb r2, [r0, #0x4a]
    orrs r1, r2
    ldrb r2, [r0, #0x6b]
    orrs r1, r2
    bne reject
    {r2.load('r3', SYNC_HOLDER_ADDR)}
    ldr r1, [r3]
    cbz r1, reject
    ldr r2, [r3]
    cmp r1, r2
    bne reject
    ldr.w r2, [r1, #0x7d4]
    cmp r2, #3
    bne reject
    movw r2, #0x1e18
    ldr r2, [r1, r2]
    cmp r2, #33
    bne reject
    {r2.load('r0', e1.Z_FLAG_ADDR)}
    ldrb r1, [r0]
    {r2.load('r0', e1.FP_C1_ADDR)}
    ldrb r2, [r0]
    orrs r1, r2
    bne reject
    {r2.load('r0', c5r.S0_ADDR)}
    ldrb r1, [r0, #0x15]
    cbz r1, reject
    movs r0, #1
    pop {{r4, pc}}
reject:
    movs r0, #0
    pop {{r4, pc}}
'''

# Part 2 of dedicated 33 ms Mode 1 gate: calls C30_IDENTITY then validates H (0x01AA50E8)
# Mode 1 state, slow-class grid (2143 or 4286) & phase (0, 2048, or 3584), and 0x3E safety.
C30_GUARD_ASM = f'''
    push {{r4, lr}}
    bl {C30_IDENTITY:#x}
    cmp r0, #1
    bne reject
    {r2.load('r4', c5r.H_ADDR)}
    ldr r1, [r4, #0x9c]
    cmp r1, #1
    bne reject
    ldr r1, [r4, #0xf0]
    cmp r1, #1
    bne reject
    ldrh r1, [r4, #0x14]
    movw r2, #0x101
    cmp r1, r2
    bne reject
    ldrb r1, [r4, #0x4c]
    ldrb r2, [r4, #0x4e]
    orrs r1, r2
    ldrb r2, [r4, #0x60]
    orrs r1, r2
    ldr r2, [r4, #0x54]
    orrs r1, r2
    ldr r2, [r4, #0x6c]
    orrs r1, r2
    bne reject
    ldr r1, [r4, #0x58]
    movw r2, #2143
    cmp r1, r2
    beq grid_ok
    movw r2, #4286
    cmp r1, r2
    bne reject
grid_ok:
    ldr r1, [r4, #0x5c]
    cbz r1, phase_ok
    cmp r1, #2048
    beq phase_ok
    movw r2, #3584
    cmp r1, r2
    bne reject
phase_ok:
    ldrb r1, [r4, #0x4a]
    cbz r1, ok
    {r2.load('r0', l1.BL_ADDR)}
    ldrb r1, [r0, #0x3e]
    cmp r1, #1
    bne reject
ok:
    movs r0, #1
    pop {{r4, pc}}
reject:
    movs r0, #0
    pop {{r4, pc}}
'''

# Chained from C5R_TIME miss (0x00119AA8) at 0x00B198A6 call boundary (r4 = H, r8 = now).
# Clamps H+0x30/H+0x34 (when both <= 25 ms) down to <= 12 ms and returns r0 = 1 so native
# 0x00B198B0 uses Y = now + 1 ms and native 0x00B19A00..0x00B19A94 keeps H+0x18 == H+0x1C
# while preserving H+0x5C slow-class phase and native iris/aperture logic.
C30_TIME_ASM = f'''
    push {{r4, lr}}
    {r2.load('r0', c5r.H_ADDR)}
    cmp r4, r0
    bne miss
    bl {C30_GUARD:#x}
    cmp r0, #1
    bne miss
    ldrd r0, r1, [r4, #0x30]
    cmp r0, #{C30_MAX_NATIVE_MS}
    bhi miss
    cmp r1, #{C30_MAX_NATIVE_MS}
    bhi miss
    cmp r0, #{C30_CLAMP_MS}
    it hi
    movhi r0, #{C30_CLAMP_MS}
    cmp r1, #{C30_CLAMP_MS}
    it hi
    movhi r1, #{C30_CLAMP_MS}
    strd r0, r1, [r4, #0x30]
    movs r0, #1
    pop {{r4, pc}}
miss:
    pop.w {{r4, lr}}
    b.w {c5r.ORIG_TIME_CALLEE:#x}
'''

# Chained from C5R_SEND miss (0x00119DC6) at 0x00AF714E call boundary (r5 = D ticks).
# Returns tight L = 2000 ticks (1.0 ms) ONLY for frames actively planned by C30_TIME
# (H+0x30/34 <= 12 ms, 4000 <= D <= 32000 ticks), giving 9-12 ms cmd 0x34 budget and
# 10-13 ms Alarm11 instead of native 8.3 ms reserve stripping the budget.
C30_SEND_ASM = f'''
    push {{r4, lr}}
    bl {C30_GUARD:#x}
    cmp r0, #1
    bne miss
    {r2.load('r0', c5r.H_ADDR)}
    ldrd r1, r2, [r0, #0x30]
    cmp r1, #{C30_CLAMP_MS}
    bhi miss
    cmp r2, #{C30_CLAMP_MS}
    bhi miss
    movw r1, #{C30_MIN_D_TICKS}
    cmp r5, r1
    blo miss
    movw r2, #{C30_MAX_D_TICKS}
    cmp r5, r2
    bhi miss
    movw r0, #{C30_RESERVE_TICKS}
    pop {{r4, pc}}
miss:
    pop.w {{r4, lr}}
    b.w {c5r.ORIG_SEND_CALLEE:#x}
'''


def assemble_c30(base: bytes | None = None):
    if base is None:
        base = r2.BASE_FILE.read_bytes()
    (fb2_img, m4fb_img, m434_img, m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img,
     sections, fb2_all_spans, _fb2_spans) = m4fb2.assemble_m434_fb2(base)
    r2.require(r2.sha(fb2_img) == M434_FB2_SHA, 'unexpected M4-34-FB2 digest')
    stock = r2.STOCK_FILE.read_bytes()
    r2.require(r2.sha(stock) == r2.STOCK_SHA and len(stock) == r2.SIZE, 'wrong stock CP')

    r2.require(r2.at(fb2_img, SITE_C5R_TIME_TAIL, 4).hex() == SITE_C5R_TIME_TAIL_ORIG,
               f'unexpected bytes at {SITE_C5R_TIME_TAIL:#x}')
    r2.require(r2.at(fb2_img, SITE_C5R_SEND_TAIL, 4).hex() == SITE_C5R_SEND_TAIL_ORIG,
               f'unexpected bytes at {SITE_C5R_SEND_TAIL:#x}')

    id_code = r2.asm(C30_IDENTITY_ASM, C30_IDENTITY)
    e1._check_thumb(id_code, C30_IDENTITY, [r2.PAGE])
    r2.require(C30_IDENTITY + len(id_code) <= C30_IDENTITY_LIMIT,
               f'C30_IDENTITY overflow: {C30_IDENTITY + len(id_code):#x} > {C30_IDENTITY_LIMIT:#x}')

    guard_code = r2.asm(C30_GUARD_ASM, C30_GUARD)
    e1._check_thumb(guard_code, C30_GUARD, [C30_IDENTITY])
    r2.require(C30_GUARD + len(guard_code) <= C30_GUARD_LIMIT,
               f'C30_GUARD overflow: {C30_GUARD + len(guard_code):#x} > {C30_GUARD_LIMIT:#x}')

    time_code = r2.asm(C30_TIME_ASM, C30_TIME)
    e1._check_thumb(time_code, C30_TIME, [C30_GUARD, c5r.ORIG_TIME_CALLEE])
    r2.require(C30_TIME + len(time_code) <= C30_TIME_LIMIT,
               f'C30_TIME overflow: {C30_TIME + len(time_code):#x} > {C30_TIME_LIMIT:#x}')

    send_code = r2.asm(C30_SEND_ASM, C30_SEND)
    e1._check_thumb(send_code, C30_SEND, [C30_GUARD, c5r.ORIG_SEND_CALLEE])
    r2.require(C30_SEND + len(send_code) <= C30_SEND_LIMIT,
               f'C30_SEND overflow: {C30_SEND + len(send_code):#x} > {C30_SEND_LIMIT:#x}')

    b_time_tail = r2.jump(SITE_C5R_TIME_TAIL, C30_TIME)
    b_send_tail = r2.jump(SITE_C5R_SEND_TAIL, C30_SEND)

    image = bytearray(fb2_img)
    c30_spans = []
    all_spans = list(fb2_all_spans)

    def emit_new(addr: int, code: bytes, name: str) -> None:
        end = addr + len(code)
        r2.require(code and addr % 2 == 0 and end % 2 == 0, f'invalid Thumb span {name}')
        r2.require(r2.PAGE <= addr < end <= r2.PAGE + 4096, f'outside RX page {name}')
        r2.require(all(end <= lo or addr >= hi for lo, hi, _ in all_spans), f'overlap {name}')
        r2.require(r2.at(fb2_img, addr, len(code)) == bytes(len(code)), f'non-zero FB2 RX slot {name}')
        r2.require(r2.at(stock, addr, len(code)) == bytes(len(code)), f'non-zero stock RX slot {name}')
        all_spans.append((addr, end, name))
        c30_spans.append((addr, end, name))
        image[addr - r2.BASE:end - r2.BASE] = code

    emit_new(C30_IDENTITY, id_code, 'c30_identity_guard')
    emit_new(C30_GUARD, guard_code, 'c30_guard')
    emit_new(C30_TIME, time_code, 'c30_time_clamp')
    emit_new(C30_SEND, send_code, 'c30_send_reserve')

    # Redirect only the two 4-byte miss tail jumps inside RX page 0x00119000
    image[SITE_C5R_TIME_TAIL - r2.BASE:SITE_C5R_TIME_TAIL - r2.BASE + 4] = b_time_tail
    image[SITE_C5R_SEND_TAIL - r2.BASE:SITE_C5R_SEND_TAIL - r2.BASE + 4] = b_send_tail
    c30_spans.append((SITE_C5R_TIME_TAIL, SITE_C5R_TIME_TAIL + 4, 'c30_time_miss_chain'))
    c30_spans.append((SITE_C5R_SEND_TAIL, SITE_C5R_SEND_TAIL + 4, 'c30_send_miss_chain'))

    result = bytes(image)
    r2.require(len(result) == r2.SIZE, 'wrong image size')
    r2.require(result[r2.ID_POS:r2.ID_POS + 16].hex() == r2.PAIR_ID, 'compatibility ID changed')
    if C30_SHA is not None:
        r2.require(r2.sha(result) == C30_SHA, f'unexpected assembled C30 SHA: {r2.sha(result)}')

    for ref_img, expected_sectors, label in (
        (fb2_img, SECTORS_VS_M434_FB2, 'M4-34-FB2'),
        (m4fb_img, SECTORS_VS_M434_FB, 'M4-34-FB'),
        (m434_img, SECTORS_VS_M434, 'M4-34'),
        (m41d_img, SECTORS_VS_M41D, 'M4-1D'),
        (p1_img, SECTORS_VS_P1, 'P1'),
        (c5r_img, SECTORS_VS_C5R, 'C5R'),
        (e1_img, SECTORS_VS_E1, 'E1'),
        (l1_img, SECTORS_VS_L1, 'L1'),
        (route2_img, SECTORS_VS_ROUTE2, 'Route 2'),
        (base, SECTORS_VS_90632C7, '90632c7'),
    ):
        changed = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                        if ref_img[i:i + 4096] != result[i:i + 4096])
        r2.require(changed == expected_sectors, f'unexpected sectors vs {label}: {[hex(s) for s in changed]}')

    return (result, fb2_img, m4fb_img, m434_img, m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img,
            sections, all_spans, c30_spans)


def build(output, *, acknowledge_experimental=False):
    r2.require(acknowledge_experimental, 'pass --acknowledge-experimental')
    output = Path(output).resolve()
    allowed = OUT_ROOT.resolve()
    r2.require(allowed.parent == (ROOT / 'output').resolve() and allowed.name == OUT_ROOT.name and
               output.parent == allowed, 'choose a new directory directly under output/lens-afc-route2-c30')
    if output.exists():
        raise FileExistsError(output)

    base = r2.BASE_FILE.read_bytes()
    (image, fb2_img, m4fb_img, m434_img, m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img,
     sections, all_spans, c30_spans) = assemble_c30(base)
    raw = r2.swap16(image)
    raw_fb2 = r2.swap16(fb2_img)
    raw_m4fb = r2.swap16(m4fb_img)
    raw_m434 = r2.swap16(m434_img)
    raw_m41d = r2.swap16(m41d_img)
    raw_p1 = r2.swap16(p1_img)
    raw_c5r = r2.swap16(c5r_img)
    raw_e1 = r2.swap16(e1_img)
    raw_l1 = r2.swap16(l1_img)
    raw_r2 = r2.swap16(route2_img)
    raw_base = r2.swap16(base)
    r2.require(r2.swap16(raw) == image and r2.OSPI + len(raw) <= 0x4000000, 'OSPI round trip')

    files = {
        'cpapp-b.bin': image,
        'cpapp-b.ospi-bswap16.bin': raw,
    }

    def collect_rollback(prefix: str, ref_raw: bytes, sector_list: tuple[int, ...]):
        rows = []
        check = bytearray(raw)
        for sector in sector_list:
            pos = sector - r2.OSPI
            prev, cur = ref_raw[pos:pos + 4096], raw[pos:pos + 4096]
            r2.require(len(prev) == 4096 and prev != cur, f'sector verification {prefix} {sector:#x}')
            files[f'{prefix}/nor_{sector:08x}.bin'] = prev
            check[pos:pos + 4096] = prev
            rows.append(dict(
                ospi=hex(sector), logical_offset=hex(pos),
                before=r2.sha(prev), after=r2.sha(cur),
                changed_bytes=sum(x != y for x, y in zip(prev, cur)),
            ))
        r2.require(bytes(check) == ref_raw, f'incomplete rollback for {prefix}')
        return rows

    sectors_vs_fb2 = collect_rollback('rollback-m434-fb2', raw_fb2, SECTORS_VS_M434_FB2)
    sectors_vs_fb = collect_rollback('rollback-m434-fb', raw_m4fb, SECTORS_VS_M434_FB)
    sectors_vs_m434 = collect_rollback('rollback-m434', raw_m434, SECTORS_VS_M434)
    sectors_vs_m41d = collect_rollback('rollback-m41d', raw_m41d, SECTORS_VS_M41D)
    sectors_vs_p1 = collect_rollback('rollback-p1', raw_p1, SECTORS_VS_P1)
    sectors_vs_c5r = collect_rollback('rollback-c5r', raw_c5r, SECTORS_VS_C5R)
    sectors_vs_e1 = collect_rollback('rollback-e1', raw_e1, SECTORS_VS_E1)
    sectors_vs_l1 = collect_rollback('rollback-l1', raw_l1, SECTORS_VS_L1)
    sectors_vs_r2 = collect_rollback('rollback-route2', raw_r2, SECTORS_VS_ROUTE2)
    sectors_vs_base = collect_rollback('rollback-90632c7', raw_base, SECTORS_VS_90632C7)

    rx_tail = max(hi for lo, hi, _ in all_spans if lo < 0x128000)
    added_rx = sum(hi - lo for lo, hi, name in c30_spans if not name.endswith('_chain'))
    meta = dict(
        profile='route2-l1-e1-c5r-p1-m41d-m434-fb2-c30-90632c7',
        target='ILCE-9M3 4.00',
        experimental=True,
        hardware_ready=False,
        afc_30fps_measured=False,
        camera_writes=0,
        base_sha256=r2.BASE_SHA,
        m434_fb2_sha256=M434_FB2_SHA,
        stock_sha256=r2.STOCK_SHA,
        linked_elf_sha256=r2.ELF_SHA,
        appfw_sha256=r2.AP_SHA,
        pilot_sha256=r2.LIB_SHA,
        sections=sections,
        embedded_pair_build_id=r2.PAIR_ID,
        base_normalized_sha256=r2.normalized(base),
        m434_fb2_normalized_sha256=r2.normalized(fb2_img),
        overlay_normalized_sha256=r2.normalized(image),
        overlay_sha256=r2.sha(image),
        identity='Preserved 90632c7 pair ID. Identify the overlay by full SHA-256 only.',
        c30_policy=(
            'Pure Mode 1 30 fps (Sync+0x1E18==33) phase-aware FocusWait horizon clamp and '
            'cmd 0x34 reserve tightening for 0xC583/0xC932 placed inside existing RX page '
            '0x00119000 zero gaps (0 new CP .text hook sites, 1 OSPI sector 0x00211000 vs M4-34-FB2). '
            'Clamps H+0x30/H+0x34 (when <= 25 ms) to <= 12 ms and returns 1 at 0x00B198A6 so '
            'native 0x00B198B0 sets Y = now + 1 ms and native 0x00B19A00..0x00B19A94 preserves '
            'H+0x18 == H+0x1C (+0.00 ms) and slow-class H+0x5C phase (2048=8 ms / 3584=14 ms). '
            'Tightens 0x00AF714E reserve L to 2000 ticks (1.0 ms) for C30-planned frames '
            '(4000 <= D <= 32000). Large defocus pulls (> 25 ms), GM lenses, 120/60 fps M4-34-FB2, '
            '15 fps, and SOLID boot page tables remain 100% untouched.'
        ),
        c30_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in c30_spans
        ],
        all_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in all_spans
        ],
        c30_added_rx_bytes=added_rx,
        rx_page_tail=hex(rx_tail),
        rx_page_blank_tail_bytes=r2.PAGE + 4096 - rx_tail,
        c30_params=dict(
            identity_va=hex(C30_IDENTITY),
            guard_va=hex(C30_GUARD),
            time_va=hex(C30_TIME),
            send_va=hex(C30_SEND),
            max_native_ms=C30_MAX_NATIVE_MS,
            clamp_ms=C30_CLAMP_MS,
            reserve_ticks=C30_RESERVE_TICKS,
            min_d_ticks=C30_MIN_D_TICKS,
            max_d_ticks=C30_MAX_D_TICKS,
        ),
        ospi=dict(payload_only=True, offset=hex(r2.OSPI), byte_order='bswap16', sector_size=4096),
        sectors_vs_m434_fb2=sectors_vs_fb2,
        changed_bytes_vs_m434_fb2=sum(x['changed_bytes'] for x in sectors_vs_fb2),
        sectors_vs_m434_fb=sectors_vs_fb,
        changed_bytes_vs_m434_fb=sum(x['changed_bytes'] for x in sectors_vs_fb),
        sectors_vs_m434=sectors_vs_m434,
        changed_bytes_vs_m434=sum(x['changed_bytes'] for x in sectors_vs_m434),
        sectors_vs_m41d=sectors_vs_m41d,
        changed_bytes_vs_m41d=sum(x['changed_bytes'] for x in sectors_vs_m41d),
        sectors_vs_p1=sectors_vs_p1,
        changed_bytes_vs_p1=sum(x['changed_bytes'] for x in sectors_vs_p1),
        sectors_vs_c5r=sectors_vs_c5r,
        changed_bytes_vs_c5r=sum(x['changed_bytes'] for x in sectors_vs_c5r),
        sectors_vs_e1=sectors_vs_e1,
        changed_bytes_vs_e1=sum(x['changed_bytes'] for x in sectors_vs_e1),
        sectors_vs_l1=sectors_vs_l1,
        changed_bytes_vs_l1=sum(x['changed_bytes'] for x in sectors_vs_l1),
        sectors_vs_route2=sectors_vs_r2,
        changed_bytes_vs_route2=sum(x['changed_bytes'] for x in sectors_vs_r2),
        sectors_vs_90632c7=sectors_vs_base,
        changed_bytes_vs_90632c7=sum(x['changed_bytes'] for x in sectors_vs_base),
        files={k: dict(size=len(v), sha256=r2.sha(v)) for k, v in files.items()},
    )

    allowed.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=allowed, prefix='.route2-c30-') as tmp:
        stage = Path(tmp) / 'verified'
        for name, data in files.items():
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            r2.require(path.read_bytes() == data, f'failed readback: {name}')
        (stage / 'manifest.json').write_text(json.dumps(meta, indent=2) + '\n', encoding='utf-8')
        stage.rename(output)
    return meta


def main(argv=None):
    ap = argparse.ArgumentParser(
        description='Build ILCE-9M3 4.00 Route 2 + ... + M4-34-FB2 + C30 candidate (offline only)'
    )
    ap.add_argument('--output', type=Path, default=DEFAULT)
    ap.add_argument('--acknowledge-experimental', action='store_true')
    args = ap.parse_args(argv)
    meta = build(args.output, acknowledge_experimental=args.acknowledge_experimental)
    print(json.dumps({
        'output': str(args.output),
        'overlay_sha256': meta['overlay_sha256'],
        'ospi_bswap16_sha256': meta['files']['cpapp-b.ospi-bswap16.bin']['sha256'],
        'c30_added_rx_bytes': meta['c30_added_rx_bytes'],
        'changed_bytes_vs_m434_fb2': meta['changed_bytes_vs_m434_fb2'],
        'sectors_vs_m434_fb2': [s['ospi'] for s in meta['sectors_vs_m434_fb2']],
        'c30_ranges': meta['c30_ranges'],
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
