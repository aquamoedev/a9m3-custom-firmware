#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R (short-budget speedup) builder.

No device I/O. Extends the exact verified Route 2 + L1 + E1 overlay (cdfe9b80...)
with strictly third-party-guarded dual-path timing and dispatch-recheck hooks:
  - 0x00B198A6 (BL 0x00119950): shared B1987A planning (B18940) + Focus
    consumption (B197C8) horizon clamp for 1 <= |step| <= 127.
  - 0x00AF714E (BL 0x00119C80): local AF4E92 reservation + pre-dispatch
    late-arrival recheck (rolls 1-2 grids via native 0x00B18A12 when unexpired).
Policy (C5R):
  - Sigma 35mm F1.4 DG II (0xC583) @ 120 fps: 6 ms (1 grid, 8.352 ms exclusion)
  - Sigma 35mm F1.4 DG II (0xC583) @ 60 fps and Samyang 35/2.8 (0xC932) @ 60/120 fps:
    14 ms (2 grids, 16.736 ms exclusion)
  - Large steps (|step| >= 128), active FocusWait/State 9, non-Mode-1, and all
    genuine Sony lenses remain on the untouched native path.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import build_lens_afc_route2 as r2
import build_lens_afc_route2_l1 as l1
import build_lens_afc_route2_e1 as e1

ROOT = r2.ROOT
OUT_ROOT = ROOT / 'output/lens-afc-route2-c5r'
DEFAULT = OUT_ROOT / '90632c7-c5r'

E1_SHA = e1.E1_SHA
C5R_SHA = '68b18dee5d8aa4b23985255fa0c0831ddbafbaa04c20de21d3a83c3ce25dd694'

SITE_TIME = 0x00B198A6
SITE_TIME_ORIGINAL = '16f005f8'  # bl #0xb2f8b4
SITE_SEND = 0x00AF714E
SITE_SEND_ORIGINAL = 'fdf7a0fe'  # bl #0xaf4e92

C5R_GUARD = 0x00119650
C5R_QGUARD = 0x001197F0
C5R_TIME = 0x00119950
C5R_SEND = 0x00119C80
C5R_TIER = 0x00119E00

ORIG_TIME_CALLEE = 0x00B2F8B4
ORIG_TIME_TAIL = 0x00B19A76
ORIG_SEND_CALLEE = 0x00AF4E92
ORIG_MONOTONIC_PUB = 0x00B18A12

H_ADDR = 0x01AA50E8
S0_ADDR = 0x01AAF30C
Q_ADDR = 0x01AA05F8
QPUB_ADDR = 0x01AA3838
EXCLUSION_ADDR = 0x01B026AC
STATE_NONE = 0x013B7584
STATE_FOCUS = 0x013B7598
Q_CALLBACK = 0x00A8E5B7
AF_REQ_A = 0x01716CF8
AF_REQ_B = 0x01717C00

SECTORS_VS_E1 = (0x211000, 0xBEF000, 0xC11000)
SECTORS_VS_L1 = tuple(sorted(set(e1.SECTORS_VS_L1) | set(SECTORS_VS_E1)))
SECTORS_VS_ROUTE2 = tuple(sorted(set(e1.SECTORS_VS_ROUTE2) | set(SECTORS_VS_E1)))
SECTORS_VS_90632C7 = tuple(sorted(set(e1.SECTORS_VS_90632C7) | set(SECTORS_VS_E1)))

SAVE_REGS = '''
    push.w {r0-r12,lr}
    mrs r12, apsr
    push.w {r3,r12}
'''

RESTORE_REGS = '''
    pop.w {r3,r12}
    msr APSR_nzcvqg, r12
    pop.w {r0-r12,lr}
'''

# Shared no-in-flight third-party eligibility gate.
# Returns r0=1 (eligible) with r1=nominal interval ms, else r0=0.
C5R_GUARD_ASM = f'''
    push {{r4,lr}}
    bl {l1.L1_GUARD:#x}
    cmp r0,#1
    bne.w reject
    {r2.load('r0', H_ADDR)}
    ldr r2,[r0,#0x9c]
    cmp r2,#1
    bne.w reject
    ldr r2,[r0,#0xf0]
    cmp r2,#1
    bne.w reject
    ldrh r2,[r0,#0x14]
    movw r3,#0x101
    cmp r2,r3
    bne.w reject
    ldrb r2,[r0,#0x4c]
    ldrb r3,[r0,#0x4d]
    orrs r2,r3
    ldrb r3,[r0,#0x4e]
    orrs r2,r3
    ldrb r3,[r0,#0x60]
    orrs r2,r3
    ldr r3,[r0,#0x54]
    orrs r2,r3
    ldr r3,[r0,#0x5c]
    orrs r2,r3
    ldr r3,[r0,#0x6c]
    orrs r2,r3
    bne.w reject
    ldr r2,[r0,#0x58]
    movw r3,#2143
    cmp r2,r3
    bne.w reject
    ldr r2,[r0]
    {r2.load('r3', STATE_NONE)}
    cmp r2,r3
    beq state
    adds r3,#20
    cmp r2,r3
    bne reject
state:
    ldr r2,[r0,#8]
    ldr r3,[r0,#0x10]
    cmp r2,#0
    bne second
    cmp r3,#0
    bne reject
    b channel
second:
    cmp r2,#2
    bne reject
    cmp r3,#5
    beq channel
    cmp r3,#4
    bne reject
    ldrb r2,[r0,#0x63]
    cmp r2,#1
    bne reject
channel:
    {r2.load('r2', l1.BL_ADDR)}
    ldrb r3,[r2,#0x19]
    cmp r3,#1
    bne reject
    ldrb r3,[r0,#0x4a]
    cmp r3,#0
    beq clean
    ldrb r2,[r2,#0x3e]
    cmp r2,#1
    bne reject
clean:
    {r2.load('r2', S0_ADDR)}
    ldrb r0,[r2,#0x16]
    ldrb r3,[r2,#0x21]
    orrs r0,r3
    ldr r3,[r2,#0x24]
    orrs r0,r3
    ldr r3,[r2,#0x34]
    orrs r0,r3
    {r2.load('r2', e1.Z_FLAG_ADDR)}
    ldrb r3,[r2]
    orrs r0,r3
    {r2.load('r2', e1.FP_C1_ADDR)}
    ldrb r3,[r2]
    orrs r0,r3
    bne reject
    movs r0,#1
    pop {{r4,pc}}
reject:
    movs r0,#0
    pop {{r4,pc}}
'''

# Latest Q slot validator: returns signed relative step in r0 and slot base in r2.
C5R_QGUARD_ASM = f'''
    {r2.load('r2', Q_ADDR)}
    ldrb r0,[r2]
    movs r3,#1
    bic r0,r3,r0
    add.w r0,r0,r0,lsl #2
    add.w r2,r2,r0,lsl #3
    ldrb r0,[r2,#4]
    cmp r0,#1
    bne bad
    ldrh r0,[r2,#0x14]
    movw r3,#0x102
    cmp r0,r3
    bne bad
    ldrb r0,[r2,#0x16]
    ldr r3,[r2,#0x24]
    orrs r0,r3
    bne bad
    ldr r0,[r2,#0x28]
    {r2.load('r3', Q_CALLBACK)}
    cmp r0,r3
    bne bad
    ldr r0,[r2,#0x10]
    bx lr
bad:
    movs r0,#0
    bx lr
'''

# Per-lens / per-rate budget selector for C5R:
#   r0 = signed relative step, r1 = nominal interval ms (8 for 120 fps, 16 for 60 fps)
#   returns target budget ms in r0 (6 for 0xC583 @ 120 fps, 14 otherwise for 1<=|step|<=127, 0 rejects).
C5R_TIER_ASM = f'''
    cmp r0,#0
    beq bad
    bgt pos
    rsbs r0,r0,#0
pos:
    cmp r0,#127
    bhi large
    movs r0,#14
    cmp r1,#8
    bne done
    {r2.load('r2', r2.LIF)}
    ldrb r3,[r2,#43]
    cmp r3,#0x83
    bne done
    movs r0,#6
done:
    bx lr
large:
    cmp r0,#255
    bhi bad
    movs r0,#0
    bx lr
bad:
    movs r0,#0
    bx lr
'''

# Dual-path horizon clamp at 0x00B198A6 (shared by planner B18940 and consumer B197C8).
C5R_TIME_ASM = SAVE_REGS + f'''
    {r2.load('r0', H_ADDR)}
    cmp r4,r0
    bne.w miss
    bl {C5R_GUARD:#x}
    cmp r0,#1
    bne.w miss
    ldr r0,[sp,#0x58]
    cmp r0,#0
    bne.w miss
    ldr r0,[sp,#0x7c]
    {r2.load('r3', 0x00B197CD)}
    cmp r0,r3
    beq consume
    {r2.load('r3', 0x00B18945)}
    cmp r0,r3
    bne.w miss
    ldr r2,[sp,#0x8c]
    {r2.load('r3', 0x00B194BF)}
    cmp r2,r3
    bne.w miss
    ldr r2,[sp,#0xb4]
    {r2.load('r3', 0x00AA44B5)}
    cmp r2,r3
    bne.w miss
    ldr r2,[sp,#0xe4]
    {r2.load('r3', 0x00AA9BD3)}
    cmp r2,r3
    bne.w miss
    ldr r2,[sp,#0x1a0]
    {r2.load('r3', AF_REQ_A)}
    cmp r2,r3
    beq action
    {r2.load('r3', AF_REQ_B)}
    cmp r2,r3
    bne.w miss
action:
    ldr r0,[r2,#0xa88]
    cmp r0,#2
    bne.w miss
    ldr r0,[r2,#0xa90]
    b classify
consume:
    ldr r2,[r4]
    {r2.load('r3', STATE_FOCUS)}
    cmp r2,r3
    bne.w miss
    ldrb r0,[r4,#0x50]
    cmp r0,#1
    bne.w miss
    bl {C5R_QGUARD:#x}
classify:
    bl {C5R_TIER:#x}
    cmp r0,#0
    beq.w miss
    movw r1,#2000
    adds r0,#1
    mul r0,r0,r1
    ldr r1,[r4,#0x20]
    movs r2,#1
    bic r1,r2,r1
    add.w r2,r4,r1,lsl #2
    ldr r2,[r2,#0x18]
    ldr r1,[r4,#0x24]
    subs r1,r2,r1
    movw r3,#33484
    cmp r1,r3
    bhi.w miss
    sub.w r1,r2,r8
    movw r3,#16742
    adds r2,r1,r3
    movw r12,#50226
    cmp r0,r3
    it hi
    addhi r12,r3
    cmp r2,r12
    bhi.w miss
    cmp r1,r0
    bge chosen
    add r1,r3
    cmp r1,r0
    bge chosen
    add r1,r3
    cmp r1,r0
    blt.w miss
chosen:
    add r1,r8
    str r1,[sp,#0x20]
    {RESTORE_REGS}
    mov lr,r5
    mov r5,r8
    add.w r8,r4,#0x18
    mov r9,r6
    ldr.w r12,[r7,#8]
    str r6,[r4,#0x24]
    str r6,[r4,#0x40]
    movs r1,#0
    strb r1,[r4,#0x51]
    movs r1,#1
    b.w {ORIG_TIME_TAIL:#x}
miss:
    {RESTORE_REGS}
    b.w {ORIG_TIME_CALLEE:#x}
'''

# Dispatch local reservation + C5R pre-dispatch late-arrival recheck at 0x00AF714E.
C5R_SEND_ASM = SAVE_REGS + f'''
    bl {C5R_GUARD:#x}
    cmp r0,#1
    bne.w miss
    bl {C5R_QGUARD:#x}
    cmp r2,r11
    bne.w miss
    bl {C5R_TIER:#x}
    cmp r0,#0
    beq.w miss
    {r2.load('r3', H_ADDR)}
    ldr r1,[r3]
    {r2.load('r2', STATE_FOCUS)}
    cmp r1,r2
    bne.w miss
    ldrb r1,[r3,#0x50]
    cmp r1,#1
    bne.w miss
    ldrb r1,[r3,#0x4f]
    cmp r1,#1
    bne.w miss
    ldr r1,[r3,#0x3c]
    ldr r2,[r3,#0x24]
    cmp r2,r1
    bne.w miss
    ldr r2,[r3,#0x20]
    movs r12,#1
    bic r2,r12,r2
    add.w r3,r3,r2,lsl #2
    ldr r2,[r3,#0x18]
    cmp r2,r1
    bne.w miss
    movw r1,#62742
    cmp r5,r1
    bhi.w miss
    movw r1,#2000
    mul r0,r0,r1
    subs r2,r5,r0
    cmp r2,r1
    bge.w enough
    cmp r5,#0
    beq.w miss
    {r2.load('r3', EXCLUSION_ADDR)}
    ldrb r2,[r3]
    cmp r2,#1
    bne.w miss
    ldr r2,[r3,#12]
    movw r12,#2143
    cmp r2,r12
    bne.w miss
    mov r6,r0
    add r6,r1
    movw r9,#16742
    add.w r4,r5,r9
    cmp r4,r6
    bge plus_one
    add r4,r9
    cmp r4,r6
    blt.w miss
plus_one:
    {r2.load('r10', H_ADDR)}
    ldr.w r1,[r10,#0x24]
    sub.w r3,r4,r5
    add r1,r3
    {r2.load('r3', QPUB_ADDR)}
    ldr r3,[r3]
    sub.w r0,r1,r3
    cmp r0,r9
    beq valid_shift
    cmp.w r0,r9,lsl #1
    bne.w miss
valid_shift:
    mov r8,r1
    add.w r0,r10,#0x18
    bl {ORIG_MONOTONIC_PUB:#x}
    ldr.w r2,[r10,#0x20]
    movs r1,#1
    bic r2,r1,r2
    add.w r2,r10,r2,lsl #2
    ldr r2,[r2,#0x18]
    cmp r2,r8
    bne.w miss
    str.w r8,[r10,#0x24]
    str.w r8,[r10,#0x3c]
    str.w r8,[r10,#0x40]
    str r4,[sp,#28]
    subs r2,r4,r6
    add.w r2,r2,#2000
enough:
    str r2,[sp,#8]
    {RESTORE_REGS}
    bx lr
miss:
    {RESTORE_REGS}
    b.w {ORIG_SEND_CALLEE:#x}
'''


def assemble_c5r(base: bytes | None = None):
    if base is None:
        base = r2.BASE_FILE.read_bytes()
    e1_img, l1_img, route2_img, sections, e1_all_spans, _ = e1.assemble_e1(base)
    r2.require(r2.sha(e1_img) == E1_SHA, 'unexpected Route 2 + L1 + E1 digest')
    stock = r2.STOCK_FILE.read_bytes()
    r2.require(r2.sha(stock) == r2.STOCK_SHA and len(stock) == r2.SIZE, 'wrong stock CP')

    r2.require(r2.at(e1_img, SITE_TIME, 4).hex() == SITE_TIME_ORIGINAL, f'unexpected bytes at {SITE_TIME:#x}')
    r2.require(r2.at(stock, SITE_TIME, 4).hex() == SITE_TIME_ORIGINAL, f'stock mismatch at {SITE_TIME:#x}')
    r2.require(r2.at(e1_img, SITE_SEND, 4).hex() == SITE_SEND_ORIGINAL, f'unexpected bytes at {SITE_SEND:#x}')
    r2.require(r2.at(stock, SITE_SEND, 4).hex() == SITE_SEND_ORIGINAL, f'stock mismatch at {SITE_SEND:#x}')

    bl_time = r2.asm(f'bl {C5R_TIME:#x}', SITE_TIME)
    e1._check_thumb(bl_time, SITE_TIME, [C5R_TIME])
    r2.require(len(bl_time) == 4, 'SITE_TIME BL redirect must be 4 bytes')

    bl_send = r2.asm(f'bl {C5R_SEND:#x}', SITE_SEND)
    e1._check_thumb(bl_send, SITE_SEND, [C5R_SEND])
    r2.require(len(bl_send) == 4, 'SITE_SEND BL redirect must be 4 bytes')

    guard_code = r2.asm(C5R_GUARD_ASM, C5R_GUARD)
    e1._check_thumb(guard_code, C5R_GUARD, [l1.L1_GUARD])

    qguard_code = r2.asm(C5R_QGUARD_ASM, C5R_QGUARD)
    e1._check_thumb(qguard_code, C5R_QGUARD, [])

    tier_code = r2.asm(C5R_TIER_ASM, C5R_TIER)
    e1._check_thumb(tier_code, C5R_TIER, [])

    time_code = r2.asm(C5R_TIME_ASM, C5R_TIME)
    e1._check_thumb(time_code, C5R_TIME, [C5R_GUARD, C5R_QGUARD, C5R_TIER, ORIG_TIME_TAIL, ORIG_TIME_CALLEE])

    send_code = r2.asm(C5R_SEND_ASM, C5R_SEND)
    e1._check_thumb(send_code, C5R_SEND, [C5R_GUARD, C5R_QGUARD, C5R_TIER, ORIG_MONOTONIC_PUB, ORIG_SEND_CALLEE])

    image = bytearray(e1_img)
    c5r_spans = []
    all_spans = list(e1_all_spans)

    def emit(addr: int, code: bytes, name: str) -> None:
        end = addr + len(code)
        r2.require(code and addr % 2 == 0 and end % 2 == 0, f'invalid Thumb span {name}')
        r2.require(all(end <= lo or addr >= hi for lo, hi, _ in all_spans), f'overlap {name}')
        if addr < 0x128000:
            r2.require(0x0011964A <= addr < end <= r2.PAGE + 4096, f'outside free RX page {name}')
            r2.require(r2.at(e1_img, addr, len(code)) == bytes(len(code)), f'non-zero E1 RX slot {name}')
            r2.require(r2.at(stock, addr, len(code)) == bytes(len(code)), f'non-zero stock RX slot {name}')
        else:
            r2.require(addr in (SITE_TIME, SITE_SEND) and len(code) == 4, f'unexpected high patch {addr:#x}')
        all_spans.append((addr, end, name))
        c5r_spans.append((addr, end, name))
        image[addr - r2.BASE:end - r2.BASE] = code

    emit(C5R_GUARD, guard_code, 'c5r_guard')
    emit(C5R_QGUARD, qguard_code, 'c5r_qguard')
    emit(C5R_TIME, time_code, 'c5r_time_hook')
    emit(C5R_SEND, send_code, 'c5r_send_recheck_hook')
    emit(C5R_TIER, tier_code, 'c5r_tier_selector')
    emit(SITE_TIME, bl_time, 'c5r_b198a6_redirect')
    emit(SITE_SEND, bl_send, 'c5r_af714e_redirect')

    result = bytes(image)
    r2.require(len(result) == r2.SIZE, 'wrong image size')
    r2.require(result[r2.ID_POS:r2.ID_POS + 16].hex() == r2.PAIR_ID, 'compatibility ID changed')
    r2.require(r2.sha(result) == C5R_SHA, f'unexpected assembled C5R SHA: {r2.sha(result)}')

    changed_e1 = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                       if e1_img[i:i + 4096] != result[i:i + 4096])
    r2.require(changed_e1 == SECTORS_VS_E1, f'unexpected sectors vs E1: {[hex(s) for s in changed_e1]}')

    changed_l1 = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                       if l1_img[i:i + 4096] != result[i:i + 4096])
    r2.require(changed_l1 == SECTORS_VS_L1, f'unexpected sectors vs L1: {[hex(s) for s in changed_l1]}')

    changed_r2 = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                       if route2_img[i:i + 4096] != result[i:i + 4096])
    r2.require(changed_r2 == SECTORS_VS_ROUTE2, f'unexpected sectors vs Route 2: {[hex(s) for s in changed_r2]}')

    changed_base = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                         if base[i:i + 4096] != result[i:i + 4096])
    r2.require(changed_base == SECTORS_VS_90632C7, f'unexpected sectors vs 90632c7: {[hex(s) for s in changed_base]}')

    return result, e1_img, l1_img, route2_img, sections, all_spans, c5r_spans


def build(output, *, acknowledge_experimental=False):
    r2.require(acknowledge_experimental, 'pass --acknowledge-experimental')
    output = Path(output).resolve()
    allowed = OUT_ROOT.resolve()
    r2.require(allowed.parent == (ROOT / 'output').resolve() and allowed.name == OUT_ROOT.name and
               output.parent == allowed, 'choose a new directory directly under output/lens-afc-route2-c5r')
    if output.exists():
        raise FileExistsError(output)

    base = r2.BASE_FILE.read_bytes()
    image, e1_img, l1_img, route2_img, sections, all_spans, c5r_spans = assemble_c5r(base)
    raw = r2.swap16(image)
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

    sectors_vs_e1 = collect_rollback('rollback-e1', raw_e1, SECTORS_VS_E1)
    sectors_vs_l1 = collect_rollback('rollback-l1', raw_l1, SECTORS_VS_L1)
    sectors_vs_r2 = collect_rollback('rollback-route2', raw_r2, SECTORS_VS_ROUTE2)
    sectors_vs_base = collect_rollback('rollback-90632c7', raw_base, SECTORS_VS_90632C7)

    rx_tail = max(hi for lo, hi, _ in all_spans if lo < 0x128000)
    added_rx = sum(hi - lo for lo, hi, _ in c5r_spans if lo < 0x128000)
    meta = dict(
        profile='route2-l1-e1-c5r-90632c7',
        target='ILCE-9M3 4.00',
        experimental=True,
        hardware_ready=False,
        afc_120fps_measured=False,
        camera_writes=0,
        base_sha256=r2.BASE_SHA,
        route2_sha256=r2.OVERLAY_SHA,
        l1_sha256=e1.L1_SHA,
        e1_sha256=E1_SHA,
        stock_sha256=r2.STOCK_SHA,
        linked_elf_sha256=r2.ELF_SHA,
        appfw_sha256=r2.AP_SHA,
        pilot_sha256=r2.LIB_SHA,
        sections=sections,
        embedded_pair_build_id=r2.PAIR_ID,
        base_normalized_sha256=r2.normalized(base),
        e1_normalized_sha256=r2.normalized(e1_img),
        overlay_normalized_sha256=r2.normalized(image),
        overlay_sha256=r2.sha(image),
        identity='Preserved 90632c7 pair ID. Identify the overlay by full SHA-256 only.',
        c5r_policy=(
            '1<=|step|<=127: 0xC583 @ 120fps -> 6ms (1 grid 8.352ms); '
            '0xC583 @ 60fps and 0xC932 @ 60/120fps -> 14ms (2 grids 16.736ms); '
            '|step|>=128 -> native fallback; dispatch recheck rolls at most +1..2 grids from Qpub'
        ),
        c5r_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in c5r_spans
        ],
        all_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in all_spans
        ],
        c5r_added_rx_bytes=added_rx,
        rx_page_tail=hex(rx_tail),
        rx_page_blank_tail_bytes=r2.PAGE + 4096 - rx_tail,
        c5r_sites=dict(
            time=dict(va=hex(SITE_TIME), entry=hex(C5R_TIME),
                      original=SITE_TIME_ORIGINAL, redirect=r2.at(image, SITE_TIME, 4).hex(),
                      fallback=hex(ORIG_TIME_CALLEE), tail=hex(ORIG_TIME_TAIL)),
            send=dict(va=hex(SITE_SEND), entry=hex(C5R_SEND),
                      original=SITE_SEND_ORIGINAL, redirect=r2.at(image, SITE_SEND, 4).hex(),
                      fallback=hex(ORIG_SEND_CALLEE), monotonic_pub=hex(ORIG_MONOTONIC_PUB)),
        ),
        ospi=dict(payload_only=True, offset=hex(r2.OSPI), byte_order='bswap16', sector_size=4096),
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
    with TemporaryDirectory(dir=allowed, prefix='.route2-c5r-') as tmp:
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
    ap = argparse.ArgumentParser(description='Build ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R candidate (offline only)')
    ap.add_argument('--output', type=Path, default=DEFAULT)
    ap.add_argument('--acknowledge-experimental', action='store_true')
    args = ap.parse_args(argv)
    meta = build(args.output, acknowledge_experimental=args.acknowledge_experimental)
    print(json.dumps({
        'output': str(args.output),
        'overlay_sha256': meta['overlay_sha256'],
        'c5r_added_rx_bytes': meta['c5r_added_rx_bytes'],
        'changed_bytes_vs_e1': meta['changed_bytes_vs_e1'],
        'sectors_vs_e1': [s['ospi'] for s in meta['sectors_vs_e1']],
        'rx_page_blank_tail_bytes': meta['rx_page_blank_tail_bytes'],
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
