#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R + P1 + M4-1D builder.

No device I/O. Extends the exact verified Route 2 + L1 + E1 + C5R + P1 overlay
(64a4fe3c...) with strictly third-party-guarded wrappers on Sony's native M=4
120 Hz AF producer and Timer5 lens consumer:
  - 0x00A92512 (BL 0x00119EF4): replaces BL 0x00B2F87C inside 0x00A924C6.
  - 0x00AF65F4 (BL 0x00119F08): replaces BL 0x00AF30D2 inside 0x00AF65D6.
  - 0x00119E80 (M41D_GUARD): delegates through verified L1_GUARD (0x001198D0),
    then enforces BL[0x1D]==1, S0[+0x10]==4, [0x01AAFBE0]==0 (B2BBE6 unblocked),
    M in {3, 4}, double-validated *[0x016BEBA0]==0x017C9D00, and
    Sync+0x848 in {1, 2} (Release or Balanced).

Policy (M4-1D):
  - AF-C Priority == 0 (AF): 100% untouched Mode 1 + E1 + C5R behavior.
  - AF-C Priority == 1 (Release) or 2 (Balanced) at 60/120 fps (M in {3, 4}) for
    declared third-party lenses (0xC583, 0xC932): unlocks Sony's built-in non-blocking
    M=4 -> AA9FA6 -> ADF52C/6E/8C -> AF65D6 -> AF3326/3424/34A6 -> 0x00435E0C (cmd 0x1D)
    -> 0x00AF12CA -> 0x004357F4 -> 0x00AF1386 -> 0x00B289AE -> UART TX fallback engine.
    Because AF3326/3424/34A6 check B27A20(0x43) directly (0 for third-party), zero
    undeclared 0x43/0x4A/0x6B packets and zero FocusWait stalls are ever emitted.
  - 15/30 fps, genuine Sony lenses (0x807D, etc.), and all other guards remain
    bit-for-bit untouched; relative to P1 only 3 OSPI 4 KiB sectors change
    (0x00211000, 0x00B8A000, 0x00BEE000; 162 changed bytes).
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

ROOT = r2.ROOT
OUT_ROOT = ROOT / 'output/lens-afc-route2-m41d'
DEFAULT = OUT_ROOT / '90632c7-m41d'

P1_SHA = p1.P1_SHA
M41D_SHA = '9cddf666a1437115750f6a8b692f185b0c810a998792a9e8d661494526625e4f'

SITE_A92512 = 0x00A92512
SITE_A92512_ORIGINAL = '9df0b3f9'  # bl #0x00b2f87c
ORIG_A92512_CALLEE = 0x00B2F87C

SITE_AF65F4 = 0x00AF65F4
SITE_AF65F4_ORIGINAL = 'fcf76dfd'  # bl #0x00af30d2
ORIG_AF65F4_CALLEE = 0x00AF30D2

M41D_GUARD = 0x00119E80
M41D_A92512 = 0x00119EF4
M41D_AF65F4 = 0x00119F08

S0_ADDR = c5r.S0_ADDR          # 0x01AAF30C (+0x10 == 4 mount state)
B1D_BLK_ADDR = 0x01AAFBE0      # B2BBE6 1D drive block flag (must be 0)
MODE_ADDR = l1.MODE_ADDR       # 0x01AA5184 (M in {3, 4} active fast burst)

SECTORS_VS_P1 = (0x211000, 0xb8a000, 0xbee000)
SECTORS_VS_C5R = tuple(sorted(set(p1.SECTORS_VS_C5R) | set(SECTORS_VS_P1)))
SECTORS_VS_E1 = tuple(sorted(set(p1.SECTORS_VS_E1) | set(SECTORS_VS_P1)))
SECTORS_VS_L1 = tuple(sorted(set(p1.SECTORS_VS_L1) | set(SECTORS_VS_P1)))
SECTORS_VS_ROUTE2 = tuple(sorted(set(p1.SECTORS_VS_ROUTE2) | set(SECTORS_VS_P1)))
SECTORS_VS_90632C7 = tuple(sorted(set(p1.SECTORS_VS_90632C7) | set(SECTORS_VS_P1)))

# Shared AAPCS guard (preserves r4-r11, returns r0=1 if M4-1D allowed else r0=0).
# Calls verified L1_GUARD (0x001198D0) first so GM 0x807D and all other 65,534 IDs
# reject immediately before touching M or Sync+0x848.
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
    {r2.load('r0', p1.SYNC_PTR_ADDR)}
    ldr r2, [r0]
    {r2.load('r4', p1.SYNC_MAIN_ADDR)}
    cmp r2, r4
    bne reject
    ldr.w r3, [r4, #{p1.SYNC_AFC_PRIO_OFF:#x}]
    ldr r2, [r0]
    cmp r2, r4
    bne reject
    subs r3, r3, #1
    cmp r3, #1
    bhi reject
    movs r0, #1
    pop {{r4, pc}}
reject:
    movs r0, #0
    pop {{r4, pc}}
'''

# Site 1 wrapper (called from 0x00A92512 in place of BL 0x00B2F87C):
# Returns 1 when M41D_GUARD()==1, otherwise tail-jumps to native 0x00B2F87C.
M41D_A92512_ASM = f'''
    push {{r4, lr}}
    bl {M41D_GUARD:#x}
    cmp r0, #1
    beq allow1
    pop.w {{r4, lr}}
    b.w {ORIG_A92512_CALLEE:#x}
allow1:
    pop {{r4, pc}}
'''

# Site 2 wrapper (called from 0x00AF65F4 in place of BL 0x00AF30D2):
# Returns 0 (ALLOW) when M41D_GUARD()==1, otherwise tail-jumps to native 0x00AF30D2.
M41D_AF65F4_ASM = f'''
    push {{r4, lr}}
    bl {M41D_GUARD:#x}
    cmp r0, #1
    beq allow0
    pop.w {{r4, lr}}
    b.w {ORIG_AF65F4_CALLEE:#x}
allow0:
    movs r0, #0
    pop {{r4, pc}}
'''


def assemble_m41d(base: bytes | None = None):
    if base is None:
        base = r2.BASE_FILE.read_bytes()
    p1_img, c5r_img, e1_img, l1_img, route2_img, sections, p1_all_spans, _ = p1.assemble_p1(base)
    r2.require(r2.sha(p1_img) == P1_SHA, 'unexpected Route 2 + L1 + E1 + C5R + P1 digest')
    stock = r2.STOCK_FILE.read_bytes()
    r2.require(r2.sha(stock) == r2.STOCK_SHA and len(stock) == r2.SIZE, 'wrong stock CP')

    for site_va, orig_hex, label in (
        (SITE_A92512, SITE_A92512_ORIGINAL, 'SITE_A92512'),
        (SITE_AF65F4, SITE_AF65F4_ORIGINAL, 'SITE_AF65F4'),
    ):
        r2.require(r2.at(p1_img, site_va, 4).hex() == orig_hex, f'unexpected P1 bytes at {label} ({site_va:#x})')
        r2.require(r2.at(stock, site_va, 4).hex() == orig_hex, f'unexpected stock bytes at {label} ({site_va:#x})')

    guard_code = r2.asm(M41D_GUARD_ASM, M41D_GUARD)
    e1._check_thumb(guard_code, M41D_GUARD, [l1.L1_GUARD])
    r2.require(M41D_GUARD + len(guard_code) == M41D_A92512,
               f'M41D_A92512 alignment drift: {M41D_GUARD + len(guard_code):#x} != {M41D_A92512:#x}')

    a9_code = r2.asm(M41D_A92512_ASM, M41D_A92512)
    e1._check_thumb(a9_code, M41D_A92512, [M41D_GUARD, ORIG_A92512_CALLEE])
    r2.require(M41D_A92512 + len(a9_code) == M41D_AF65F4,
               f'M41D_AF65F4 alignment drift: {M41D_A92512 + len(a9_code):#x} != {M41D_AF65F4:#x}')

    af_code = r2.asm(M41D_AF65F4_ASM, M41D_AF65F4)
    e1._check_thumb(af_code, M41D_AF65F4, [M41D_GUARD, ORIG_AF65F4_CALLEE])

    bl_a9 = r2.asm(f'bl {M41D_A92512:#x}', SITE_A92512)
    bl_af = r2.asm(f'bl {M41D_AF65F4:#x}', SITE_AF65F4)
    e1._check_thumb(bl_a9, SITE_A92512, [M41D_A92512])
    e1._check_thumb(bl_af, SITE_AF65F4, [M41D_AF65F4])
    r2.require(len(bl_a9) == 4 and len(bl_af) == 4, 'site BL redirects must be 4 bytes')

    rx_end = M41D_AF65F4 + len(af_code)
    r2.require(0x00119E72 <= M41D_GUARD < rx_end <= r2.PAGE + 4096, 'M4-1D RX stubs outside blank tail')
    r2.require(all(rx_end <= lo or M41D_GUARD >= hi for lo, hi, _ in p1_all_spans), 'overlap with existing RX spans')
    r2.require(r2.at(p1_img, M41D_GUARD, rx_end - M41D_GUARD) == bytes(rx_end - M41D_GUARD),
               'non-zero P1 RX slot for M4-1D')
    r2.require(r2.at(stock, M41D_GUARD, rx_end - M41D_GUARD) == bytes(rx_end - M41D_GUARD),
               'non-zero stock RX slot for M4-1D')

    image = bytearray(p1_img)
    image[M41D_GUARD - r2.BASE:M41D_A92512 - r2.BASE] = guard_code
    image[M41D_A92512 - r2.BASE:M41D_AF65F4 - r2.BASE] = a9_code
    image[M41D_AF65F4 - r2.BASE:rx_end - r2.BASE] = af_code
    image[SITE_A92512 - r2.BASE:SITE_A92512 - r2.BASE + 4] = bl_a9
    image[SITE_AF65F4 - r2.BASE:SITE_AF65F4 - r2.BASE + 4] = bl_af

    m41d_spans = [
        (M41D_GUARD, M41D_A92512, 'm41d_guard'),
        (M41D_A92512, M41D_AF65F4, 'm41d_a92512_wrapper'),
        (M41D_AF65F4, rx_end, 'm41d_af65f4_wrapper'),
        (SITE_A92512, SITE_A92512 + 4, 'm41d_site_a92512_bl'),
        (SITE_AF65F4, SITE_AF65F4 + 4, 'm41d_site_af65f4_bl'),
    ]
    all_spans = list(p1_all_spans) + m41d_spans

    result = bytes(image)
    r2.require(len(result) == r2.SIZE, 'wrong image size')
    r2.require(result[r2.ID_POS:r2.ID_POS + 16].hex() == r2.PAIR_ID, 'compatibility ID changed')
    r2.require(r2.sha(result) == M41D_SHA, f'unexpected assembled M4-1D SHA: {r2.sha(result)}')

    for ref_img, expected_sectors, label in (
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

    return result, p1_img, c5r_img, e1_img, l1_img, route2_img, sections, all_spans, m41d_spans


def build(output, *, acknowledge_experimental=False):
    r2.require(acknowledge_experimental, 'pass --acknowledge-experimental')
    output = Path(output).resolve()
    allowed = OUT_ROOT.resolve()
    r2.require(allowed.parent == (ROOT / 'output').resolve() and allowed.name == OUT_ROOT.name and
               output.parent == allowed, 'choose a new directory directly under output/lens-afc-route2-m41d')
    if output.exists():
        raise FileExistsError(output)

    base = r2.BASE_FILE.read_bytes()
    image, p1_img, c5r_img, e1_img, l1_img, route2_img, sections, all_spans, m41d_spans = assemble_m41d(base)
    raw = r2.swap16(image)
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

    sectors_vs_p1 = collect_rollback('rollback-p1', raw_p1, SECTORS_VS_P1)
    sectors_vs_c5r = collect_rollback('rollback-c5r', raw_c5r, SECTORS_VS_C5R)
    sectors_vs_e1 = collect_rollback('rollback-e1', raw_e1, SECTORS_VS_E1)
    sectors_vs_l1 = collect_rollback('rollback-l1', raw_l1, SECTORS_VS_L1)
    sectors_vs_r2 = collect_rollback('rollback-route2', raw_r2, SECTORS_VS_ROUTE2)
    sectors_vs_base = collect_rollback('rollback-90632c7', raw_base, SECTORS_VS_90632C7)

    rx_tail = max(hi for lo, hi, _ in all_spans if lo < 0x128000)
    rx_added = m41d_spans[2][1] - m41d_spans[0][0]
    meta = dict(
        profile='route2-l1-e1-c5r-p1-m41d-90632c7',
        target='ILCE-9M3 4.00',
        experimental=True,
        hardware_ready=False,
        afc_120fps_measured=False,
        camera_writes=0,
        base_sha256=r2.BASE_SHA,
        route2_sha256=r2.OVERLAY_SHA,
        l1_sha256=e1.L1_SHA,
        e1_sha256=e1.E1_SHA,
        c5r_sha256=c5r.C5R_SHA,
        p1_sha256=P1_SHA,
        stock_sha256=r2.STOCK_SHA,
        linked_elf_sha256=r2.ELF_SHA,
        appfw_sha256=r2.AP_SHA,
        pilot_sha256=r2.LIB_SHA,
        sections=sections,
        embedded_pair_build_id=r2.PAIR_ID,
        base_normalized_sha256=r2.normalized(base),
        p1_normalized_sha256=r2.normalized(p1_img),
        overlay_normalized_sha256=r2.normalized(image),
        overlay_sha256=r2.sha(image),
        identity='Preserved 90632c7 pair ID. Identify the overlay by full SHA-256 only.',
        m41d_policy=(
            'At 60/120 fps for 0xC583/0xC932: Sync+0x848==0 (AF priority) keeps Mode 1 + E1 + C5R untouched; '
            'Sync+0x848 in {1, 2} (Release/Balanced) with M in {3, 4}, BL[0x1D]==1, BL[0x43/0x4A/0x6B]==0, '
            'S0+0x10==4, [0x01AAFBE0]==0 activates native M=4 -> AF65D6 -> AF3326/3424/34A6 -> 0x00435E0C (cmd 0x1D) '
            'non-blocking 120 Hz tracking; 15/30 fps and genuine Sony lenses remain bit-for-bit untouched'
        ),
        m41d_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in m41d_spans
        ],
        all_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in all_spans
        ],
        m41d_added_rx_bytes=rx_added,
        rx_page_tail=hex(rx_tail),
        rx_page_blank_tail_bytes=r2.PAGE + 4096 - rx_tail,
        m41d_sites=[
            dict(va=hex(SITE_A92512), entry=hex(M41D_A92512),
                 original=SITE_A92512_ORIGINAL, redirect=r2.at(image, SITE_A92512, 4).hex(),
                 orig_callee=hex(ORIG_A92512_CALLEE)),
            dict(va=hex(SITE_AF65F4), entry=hex(M41D_AF65F4),
                 original=SITE_AF65F4_ORIGINAL, redirect=r2.at(image, SITE_AF65F4, 4).hex(),
                 orig_callee=hex(ORIG_AF65F4_CALLEE)),
        ],
        m41d_guard=dict(
            va=hex(M41D_GUARD),
            allowed_priorities=[1, 2],
            allowed_modes=[3, 4],
            required_bl_cmd='0x1d',
            forbidden_bl_cmds=['0x43', '0x4a', '0x6b'],
            s0_addr=hex(S0_ADDR),
            b1d_blk_addr=hex(B1D_BLK_ADDR),
            mode_addr=hex(MODE_ADDR),
        ),
        ospi=dict(payload_only=True, offset=hex(r2.OSPI), byte_order='bswap16', sector_size=4096),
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
    with TemporaryDirectory(dir=allowed, prefix='.route2-m41d-') as tmp:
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
    ap = argparse.ArgumentParser(description='Build ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R + P1 + M4-1D candidate (offline only)')
    ap.add_argument('--output', type=Path, default=DEFAULT)
    ap.add_argument('--acknowledge-experimental', action='store_true')
    args = ap.parse_args(argv)
    meta = build(args.output, acknowledge_experimental=args.acknowledge_experimental)
    print(json.dumps({
        'output': str(args.output),
        'overlay_sha256': meta['overlay_sha256'],
        'm41d_added_rx_bytes': meta['m41d_added_rx_bytes'],
        'changed_bytes_vs_p1': meta['changed_bytes_vs_p1'],
        'sectors_vs_p1': [s['ospi'] for s in meta['sectors_vs_p1']],
        'rx_page_blank_tail_bytes': meta['rx_page_blank_tail_bytes'],
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
