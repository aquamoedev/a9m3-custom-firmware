#!/usr/bin/env python3
"""Route 2 + L1 + E1 + C5R + P3 + M4-1D tracking fix.

The previous M4-1D image sent Balanced (priority 2) through native M=4. That
branch has no normal 0x34 tracking writes, so the lens can move without fresh
focus metadata. This image keeps AF (0) and Balanced (2) on the real Mode-1
0x34 path, adds the narrow P1H HOLD shortcut, and reserves the M=4 fast path
for Release (1) only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import build_lens_afc_route2 as r2
import build_lens_afc_route2_c5r as c5r
import build_lens_afc_route2_e1 as e1
import build_lens_afc_route2_l1 as l1

ROOT = r2.ROOT
OUT_ROOT = ROOT / 'output/lens-afc-route2-m41d-fix'
DEFAULT = OUT_ROOT / '90632c7-m41d-fix'

SITE_L1_CALL = 0x001197CE
SITE_L1_CALL_ORIGINAL = '00f07ff8'
P3_GUARD = 0x00119E40
HOLD_SITE = 0x001199E4
HOLD_SITE_ORIGINAL = 'd2f8880a'
HOLD_ENTRY = 0x00119EA0

SITE_A92512 = 0x00A92512
SITE_A92512_ORIGINAL = '9df0b3f9'
ORIG_A92512_CALLEE = 0x00B2F87C
SITE_AF65F4 = 0x00AF65F4
SITE_AF65F4_ORIGINAL = 'fcf76dfd'
ORIG_AF65F4_CALLEE = 0x00AF30D2

FIX_M41D_GUARD = 0x00119F40
FIX_M41D_A92512 = 0x00119FC4
FIX_M41D_AF65F4 = 0x00119FD8
S0_ADDR = c5r.S0_ADDR
B1D_BLK_ADDR = 0x01AAFBE0
MODE_ADDR = l1.MODE_ADDR
SYNC_PTR_ADDR = 0x016BEBA0
SYNC_MAIN_ADDR = 0x017C9D00
SYNC_AFC_PRIO_OFF = 0x848
FIX_SHA = '6955426abb889ca2d527cc74c2d83e0cef39cdd66caca28021287bdf4b4c6c34'
FIX_SECTORS_VS_C5R = (0x00211000, 0x00B8A000, 0x00BEE000)

P3_GUARD_ASM = f'''
    push {{r4,lr}}
    bl {l1.L1_GUARD:#x}
    cmp r0,#1
    bne done
    {r2.load('r3', SYNC_PTR_ADDR)}
    ldr r2,[r3]
    {r2.load('r4', SYNC_MAIN_ADDR)}
    cmp r2,r4
    bne original
    ldr.w r2,[r4,#{SYNC_AFC_PRIO_OFF:#x}]
    ldr r3,[r3]
    cmp r3,r4
    bne original
    cmp r2,#0
    beq done
    cmp r2,#2
    beq done
original:
    movs r0,#0
done:
    pop {{r4,pc}}
'''

# P1H/P3 narrow HOLD shortcut. It can only reuse a fresh zero-step request
# with empty flags, both Q slots invalid, and a 4,000..33,484 tick window.
HOLD_ASM = f'''
    ldr.w r0,[r2,#0xa88]
    cmp r0,#0
    bne resume
    ldr.w r3,[r2,#0xa90]
    cmp r3,#0
    bne resume
    ldr r3,[sp,#0x48]
    cmp r3,#1
    bne resume
    ldr r3,[r4,#8]
    ldr r1,[r4,#0x10]
    orrs r3,r1
    ldr r1,[r4,#12]
    orrs r3,r1
    ldrb r1,[r4,#0x50]
    orrs r3,r1
    ldrb r1,[r4,#0x63]
    orrs r3,r1
    bne resume
    {r2.load('r3', 0x01AA05F8)}
    ldrb r1,[r3,#4]
    ldrb r3,[r3,#44]
    orrs r1,r3
    bne resume
    ldr r3,[r4,#0x20]
    movs r1,#1
    bic r3,r1,r3
    add.w r3,r4,r3,lsl #2
    ldr r1,[r3,#24]
    ldr r3,[r4,#36]
    cmp r1,r3
    bne resume
    {r2.load('r3', 0x01AA3838)}
    ldr r3,[r3]
    cmp r1,r3
    bne resume
    sub.w r3,r1,r8
    movw r12,#4000
    cmp r3,r12
    blo resume
    movw r12,#33484
    cmp r3,r12
    bhi resume
    b.w 0x00119A70
resume:
    b.w 0x001199E8
'''

M41D_GUARD_ASM = f'''
    push {{r4, lr}}
    bl {l1.L1_GUARD:#x}
    cmp r0, #1
    bne reject
    {r2.load('r0', l1.BL_ADDR)}
    ldrb.w r1, [r0, #0x1d]
    cmp r1, #1
    bne reject
    {r2.load('r0', S0_ADDR)}
    ldr r1, [r0, #0x10]
    cmp r1, #4
    bne reject
    {r2.load('r0', B1D_BLK_ADDR)}
    ldrb r1, [r0]
    cmp r1, #0
    bne reject
    {r2.load('r0', MODE_ADDR)}
    ldr r1, [r0]
    subs r1, r1, #3
    cmp r1, #1
    bhi reject
    {r2.load('r0', SYNC_PTR_ADDR)}
    ldr r2, [r0]
    {r2.load('r4', SYNC_MAIN_ADDR)}
    cmp r2, r4
    bne reject
    ldr.w r3, [r4, #{SYNC_AFC_PRIO_OFF:#x}]
    {r2.load('r2', SYNC_MAIN_ADDR + 0x1e18)}
    ldr r2, [r2]
    cmp r2, #8
    beq cadence_ok
    cmp r2, #16
    bne reject
cadence_ok:
    ldr r2, [r0]
    cmp r2, r4
    bne reject
    cmp r3, #1
    bne reject
    movs r0, #1
    pop {{r4, pc}}
reject:
    movs r0, #0
    pop {{r4, pc}}
'''

M41D_A92512_ASM = f'''
    push {{r4, lr}}
    bl {FIX_M41D_GUARD:#x}
    cmp r0, #1
    beq allow1
    pop.w {{r4, lr}}
    b.w {ORIG_A92512_CALLEE:#x}
allow1:
    pop {{r4, pc}}
'''

M41D_AF65F4_ASM = f'''
    push {{r4, lr}}
    bl {FIX_M41D_GUARD:#x}
    cmp r0, #1
    beq allow0
    pop.w {{r4, lr}}
    b.w {ORIG_AF65F4_CALLEE:#x}
allow0:
    movs r0, #0
    pop {{r4, pc}}
'''


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def assemble_fix(base: bytes | None = None):
    if base is None:
        base = r2.BASE_FILE.read_bytes()
    c5r_img, e1_img, l1_img, route2_img, sections, c5r_spans, _ = c5r.assemble_c5r(base)
    stock = r2.STOCK_FILE.read_bytes()
    r2.require(sha(stock) == r2.STOCK_SHA and len(stock) == r2.SIZE, 'wrong stock CP')
    r2.require(r2.at(c5r_img, SITE_L1_CALL, 4).hex() == SITE_L1_CALL_ORIGINAL, 'unexpected L1 call bytes')
    r2.require(r2.at(c5r_img, HOLD_SITE, 4).hex() == HOLD_SITE_ORIGINAL, 'unexpected HOLD site bytes')
    for site, original in ((SITE_A92512, SITE_A92512_ORIGINAL), (SITE_AF65F4, SITE_AF65F4_ORIGINAL)):
        r2.require(r2.at(c5r_img, site, 4).hex() == original, f'unexpected site bytes at {site:#x}')

    p3_call = r2.asm(f'bl {P3_GUARD:#x}', SITE_L1_CALL)
    p3_guard = r2.asm(P3_GUARD_ASM, P3_GUARD)
    hold_jump = r2.asm(f'b.w {HOLD_ENTRY:#x}', HOLD_SITE)
    hold_code = r2.asm(HOLD_ASM, HOLD_ENTRY)
    r2.require(P3_GUARD + len(p3_guard) <= HOLD_ENTRY, 'P3 guard/HOLD overlap')
    r2.require(HOLD_ENTRY + len(hold_code) <= FIX_M41D_GUARD, 'HOLD/fix stub overlap')
    r2.require(HOLD_ENTRY + len(hold_code) <= r2.PAGE + 4096, 'HOLD outside RX tail')
    for lo, hi, _ in c5r_spans:
        r2.require(HOLD_ENTRY + len(hold_code) <= lo or P3_GUARD >= hi, 'P3/HOLD overlap')
    r2.require(r2.at(c5r_img, P3_GUARD, len(p3_guard)) == bytes(len(p3_guard)), 'P3 guard slot not blank')
    r2.require(r2.at(c5r_img, HOLD_ENTRY, len(hold_code)) == bytes(len(hold_code)), 'HOLD slot not blank')

    guard = r2.asm(M41D_GUARD_ASM, FIX_M41D_GUARD)
    a9 = r2.asm(M41D_A92512_ASM, FIX_M41D_A92512)
    af = r2.asm(M41D_AF65F4_ASM, FIX_M41D_AF65F4)
    r2.require(FIX_M41D_GUARD + len(guard) == FIX_M41D_A92512, 'M41D guard alignment drift')
    r2.require(FIX_M41D_A92512 + len(a9) == FIX_M41D_AF65F4, 'M41D A92512 alignment drift')
    rx_end = FIX_M41D_AF65F4 + len(af)
    r2.require(rx_end <= r2.PAGE + 4096, 'M41D stubs outside RX tail')
    r2.require(r2.at(c5r_img, FIX_M41D_GUARD, rx_end - FIX_M41D_GUARD) == bytes(rx_end - FIX_M41D_GUARD), 'M41D slot not blank')

    image = bytearray(c5r_img)
    image[SITE_L1_CALL-r2.BASE:SITE_L1_CALL-r2.BASE+4] = p3_call
    image[P3_GUARD-r2.BASE:P3_GUARD-r2.BASE+len(p3_guard)] = p3_guard
    image[HOLD_SITE-r2.BASE:HOLD_SITE-r2.BASE+4] = hold_jump
    image[HOLD_ENTRY-r2.BASE:HOLD_ENTRY-r2.BASE+len(hold_code)] = hold_code
    image[FIX_M41D_GUARD-r2.BASE:FIX_M41D_GUARD-r2.BASE+len(guard)] = guard
    image[FIX_M41D_A92512-r2.BASE:FIX_M41D_A92512-r2.BASE+len(a9)] = a9
    image[FIX_M41D_AF65F4-r2.BASE:FIX_M41D_AF65F4-r2.BASE+len(af)] = af
    image[SITE_A92512-r2.BASE:SITE_A92512-r2.BASE+4] = r2.asm(f'bl {FIX_M41D_A92512:#x}', SITE_A92512)
    image[SITE_AF65F4-r2.BASE:SITE_AF65F4-r2.BASE+4] = r2.asm(f'bl {FIX_M41D_AF65F4:#x}', SITE_AF65F4)
    result = bytes(image)
    r2.require(len(result) == r2.SIZE and result[r2.ID_POS:r2.ID_POS+16].hex() == r2.PAIR_ID, 'image identity changed')
    r2.require(sha(result) == FIX_SHA, f'unexpected fixed image SHA: {sha(result)}')
    changed_vs_c5r = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096) if c5r_img[i:i+4096] != result[i:i+4096])
    r2.require(changed_vs_c5r == FIX_SECTORS_VS_C5R, f'unexpected fixed sectors: {[hex(x) for x in changed_vs_c5r]}')
    spans = list(c5r_spans) + [
        (SITE_L1_CALL, SITE_L1_CALL+4, 'p3_l1_call_redirect'),
        (P3_GUARD, P3_GUARD+len(p3_guard), 'p3_priority_guard'),
        (HOLD_SITE, HOLD_SITE+4, 'p1h_hold_redirect'),
        (HOLD_ENTRY, HOLD_ENTRY+len(hold_code), 'p1h_hold_branch'),
        (FIX_M41D_GUARD, FIX_M41D_GUARD+len(guard), 'm41d_fix_guard'),
        (FIX_M41D_A92512, FIX_M41D_A92512+len(a9), 'm41d_fix_a92512'),
        (FIX_M41D_AF65F4, rx_end, 'm41d_fix_af65f4'),
        (SITE_A92512, SITE_A92512+4, 'm41d_fix_site_a92512'),
        (SITE_AF65F4, SITE_AF65F4+4, 'm41d_fix_site_af65f4'),
    ]
    return result, c5r_img, e1_img, l1_img, route2_img, base, sections, spans


def build(output, *, acknowledge_experimental=False):
    r2.require(acknowledge_experimental, 'pass --acknowledge-experimental')
    output = Path(output).resolve()
    if output.parent != OUT_ROOT.resolve():
        raise ValueError('choose a new directory directly under output/lens-afc-route2-m41d-fix')
    if output.exists():
        raise FileExistsError(output)
    base = r2.BASE_FILE.read_bytes()
    image, c5r_img, e1_img, l1_img, route2_img, base, sections, spans = assemble_fix(base)
    raw = r2.swap16(image)
    refs = {
        'c5r': (r2.swap16(c5r_img), tuple(c5r.SECTORS_VS_90632C7)),
        'e1': (r2.swap16(e1_img), tuple(c5r.SECTORS_VS_E1)),
        'l1': (r2.swap16(l1_img), tuple(c5r.SECTORS_VS_L1)),
        'route2': (r2.swap16(route2_img), tuple(c5r.SECTORS_VS_ROUTE2)),
        '90632c7': (r2.swap16(base), tuple(c5r.SECTORS_VS_90632C7)),
    }
    files = {'cpapp-b.bin': image, 'cpapp-b.ospi-bswap16.bin': raw}
    sector_rows = {}
    for label, (ref, _) in refs.items():
        changed = tuple(r2.OSPI+i for i in range(0, r2.SIZE, 4096) if ref[i:i+4096] != raw[i:i+4096])
        rows = []
        check = bytearray(raw)
        for sec in changed:
            pos = sec-r2.OSPI
            prev, cur = ref[pos:pos+4096], raw[pos:pos+4096]
            files[f'rollback-{label}/nor_{sec:08x}.bin'] = prev
            check[pos:pos+4096] = prev
            rows.append({'ospi':hex(sec), 'logical_offset':hex(pos), 'before':sha(prev), 'after':sha(cur), 'changed_bytes':sum(a!=b for a,b in zip(prev,cur))})
        r2.require(bytes(check) == ref, f'incomplete rollback for {label}')
        sector_rows[label] = rows
    meta = {
        'profile':'route2-l1-e1-c5r-p3-m41d-fix-90632c7', 'target':'ILCE-9M3 4.00',
        'experimental':True, 'hardware_ready':False, 'camera_writes':0,
        'overlay_sha256':sha(image), 'base_sha256':r2.BASE_SHA, 'c5r_sha256':c5r.C5R_SHA,
        'e1_sha256':e1.E1_SHA, 'l1_sha256':e1.L1_SHA, 'route2_sha256':r2.OVERLAY_SHA,
        'embedded_pair_build_id':r2.PAIR_ID, 'sections':sections,
        'behavior': {
            'priority_0_af':'Mode 1 + real 0x34 tracking + narrow HOLD shortcut',
            'priority_1_release':'M=4 fast branch, unchanged M4-1D behavior',
            'priority_2_balanced':'Mode 1 + real 0x34 tracking + narrow HOLD shortcut',
            'focus_marker':'kept on the native AF producer path for AF and Balanced',
        },
        'p3_guard': {'va':hex(P3_GUARD), 'mode1_priorities':[0,2], 'fast_priority':1},
        'hold_branch': {'site':hex(HOLD_SITE), 'entry':hex(HOLD_ENTRY), 'end':hex(HOLD_ENTRY + (next(hi for lo, hi, name in spans if lo == HOLD_ENTRY) - HOLD_ENTRY))},
        'm41d_sites': [
            {'va':hex(SITE_A92512),'entry':hex(FIX_M41D_A92512),'redirect':r2.at(image,SITE_A92512,4).hex(),'original':SITE_A92512_ORIGINAL},
            {'va':hex(SITE_AF65F4),'entry':hex(FIX_M41D_AF65F4),'redirect':r2.at(image,SITE_AF65F4,4).hex(),'original':SITE_AF65F4_ORIGINAL},
        ],
        'sectors': sector_rows,
        'changed_bytes_vs_c5r':sum(x['changed_bytes'] for x in sector_rows['c5r']),
        'files': {k:{'size':len(v),'sha256':sha(v)} for k,v in files.items()},
        'ranges': [{'va':hex(lo),'end_exclusive':hex(hi),'size':hi-lo,'purpose':name,'sha256':sha(r2.at(image,lo,hi-lo))} for lo,hi,name in spans],
    }
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=OUT_ROOT, prefix='.m41d-fix-') as tmp:
        stage=Path(tmp)/'verified'
        for name,data in files.items():
            path=stage/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data);r2.require(path.read_bytes()==data,f'failed readback {name}')
        (stage/'manifest.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        stage.rename(output)
    return meta


def main(argv=None):
    ap=argparse.ArgumentParser(description='Build tracking-preserving Route 2 + P3 + M4-1D fix')
    ap.add_argument('--output',type=Path,default=DEFAULT)
    ap.add_argument('--acknowledge-experimental',action='store_true')
    args=ap.parse_args(argv)
    meta=build(args.output,acknowledge_experimental=args.acknowledge_experimental)
    print(json.dumps({'output':str(args.output),'overlay_sha256':meta['overlay_sha256'],'changed_bytes_vs_c5r':meta['changed_bytes_vs_c5r'],'sectors_vs_c5r':[x['ospi'] for x in meta['sectors']['c5r']]},ensure_ascii=False,indent=2))

if __name__=='__main__':
    main()
