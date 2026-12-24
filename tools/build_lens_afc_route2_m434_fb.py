#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R + P1 + M4-1D + M4-34 + M4-34-FB builder.

No device I/O. Extends the verified M4-34 overlay (1aeab953...) by unblanking the
native cmd 0x35 dvcode -> AF Ring -> 0x00AA7A30 PDAF feedback path during active M=4
burst on third-party lenses (0xC583, 0xC932) that lack Sony GM fcpos (cmd 0x4A):
  - 0x0040D118 (BL 0x00119FB8 -> M4FB_3D7A, 26 B): replaces BL 0x00AA3D7A inside
    0x0040D09C (the only caller of 0x00AA3D7A in the firmware). When M41D_GUARD()==1,
    clears [SEQ+0x152C]=0 (extinguishing any pre-burst dvcode blanking and disarming
    0x00AA3DF0 / 0x00AA3E22) and returns without setting the 16.68 ms blanking deadline
    or zeroing b_v; otherwise tail-jumps to native 0x00AA3D7A.
  - 0x0040D130 (BL 0x00119FD2 -> M4FB_0688, 20 B): replaces BL 0x00AD0688 inside
    0x0040D09C (the only caller of 0x00AD0688 in the firmware). When M41D_GUARD()==1,
    returns without wiping pending AF Ring slots (+0x18 in {1, 2}) to +0x18=3 (INVALID);
    otherwise tail-jumps to native 0x00AD0688.
  - 0x00ACF974..0x00ACF97D (BL 0x00119FE6 -> M4FB_FLAG13, 24 B; + 3x NOP): replaces
    movw/movt/ldrb of *(uint8_t*)0x01A136E0 in AF Ring slot init (0x00ACF8FA). When
    M41D_GUARD()==1, returns r1=0 while preserving r0 so [AF_Ring+0x13] stays 1 (allowing
    0x00AD12A8 to store live p04/sens and 0x00AD0576 to wait for dvcode completion);
    otherwise loads native *(uint8_t*)0x01A136E0 into r1.

Policy (M4-34-FB):
  - Keeps M=4 non-blocking 120/60 fps shutter cadence and M4-34 even-VD cmd 0x34 motor
    drive while feeding live odd-VD cmd 0x35 position (p51c -> p04/sens -> dvcode_valid
    [+0x5C]=1) into 0x00AA7A30 so PDAF + Kalman predictor run closed-loop at 120/60 fps
    instead of aborting with "LC: fcpos and dvcode are both disabled".
  - AF-C Priority == 0 (AF), genuine Sony lenses (0x807D, etc.), 15/30 fps, M=7/idle,
    and SOLID boot page tables remain 100% bit-for-bit untouched.
  - All 3 stubs total 70 B inside the remaining 72 B blank tail of RX page 0x00119000
    (0x00119FB8..0x00119FFE); relative to M4-34 only 3 OSPI 4 KiB sectors change
    (0x00211000, 0x00505000, 0x00BC7000).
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

ROOT = r2.ROOT
OUT_ROOT = ROOT / 'output/lens-afc-route2-m434-fb'
DEFAULT = OUT_ROOT / '90632c7-m434-fb'

M434_SHA = m434.M434_SHA
M434_FB_SHA = '4bd305e119385adce73eb4d6e4b278bceb4ebaafd64422b10dda2778a0a2b82d'

SITE_40D118 = 0x0040D118
SITE_40D118_ORIGINAL = '96f22ff6'            # bl #0x00aa3d7a
ORIG_40D118_CALLEE = 0x00AA3D7A

SITE_40D130 = 0x0040D130
SITE_40D130_ORIGINAL = 'c3f2aaf2'            # bl #0x00ad0688
ORIG_40D130_CALLEE = 0x00AD0688

SITE_ACF974 = 0x00ACF974
SITE_ACF974_ORIGINAL = '43f2e061c0f2a1110978'  # movw r1, #0x36e0; movt r1, #0x1a1; ldrb r1, [r1]
M4_ACTIVE_FLAG_ADDR = 0x01A136E0

M4FB_3D7A = 0x00119FB8
M4FB_0688 = 0x00119FD2
M4FB_FLAG13 = 0x00119FE6

SECTORS_VS_M434 = (0x211000, 0x505000, 0xBC7000)
SECTORS_VS_M41D = tuple(sorted(set(m434.SECTORS_VS_M41D) | set(SECTORS_VS_M434)))
SECTORS_VS_P1 = tuple(sorted(set(m434.SECTORS_VS_P1) | set(SECTORS_VS_M434)))
SECTORS_VS_C5R = tuple(sorted(set(m434.SECTORS_VS_C5R) | set(SECTORS_VS_M434)))
SECTORS_VS_E1 = tuple(sorted(set(m434.SECTORS_VS_E1) | set(SECTORS_VS_M434)))
SECTORS_VS_L1 = tuple(sorted(set(m434.SECTORS_VS_L1) | set(SECTORS_VS_M434)))
SECTORS_VS_ROUTE2 = tuple(sorted(set(m434.SECTORS_VS_ROUTE2) | set(SECTORS_VS_M434)))
SECTORS_VS_90632C7 = tuple(sorted(set(m434.SECTORS_VS_90632C7) | set(SECTORS_VS_M434)))

# Hook 1 (called from 0x0040D118 with r0 = SEQ+0x14E0, r1 = deadline_us):
# Preserves 8-byte SP alignment ({r0, r1, r2, lr} = 16 B) and relies on pop.w not touching APSR.
M4FB_3D7A_ASM = f'''
    push {{r0, r1, r2, lr}}
    bl {m41d.M41D_GUARD:#x}
    cmp r0, #1
    pop.w {{r0, r1, r2, lr}}
    beq clear_blank
    b.w {ORIG_40D118_CALLEE:#x}
clear_blank:
    movs r1, #0
    strb.w r1, [r0, #0x4c]
    bx lr
'''

# Hook 2 (called from 0x0040D130 with no args):
# Preserves 8-byte SP alignment ({r4, lr} = 8 B).
M4FB_0688_ASM = f'''
    push {{r4, lr}}
    bl {m41d.M41D_GUARD:#x}
    cmp r0, #1
    beq skip_wipe
    pop.w {{r4, lr}}
    b.w {ORIG_40D130_CALLEE:#x}
skip_wipe:
    pop {{r4, pc}}
'''

# Hook 3 (called from 0x00ACF974 with live r0 = candidate [AF_Ring+0x13] value):
# Preserves r0 and 8-byte SP alignment ({r0, lr} = 8 B); returns r1 = 0 when guarded,
# else native *(uint8_t*)0x01A136E0.
M4FB_FLAG13_ASM = f'''
    push {{r0, lr}}
    bl {m41d.M41D_GUARD:#x}
    movs r1, #0
    cmp r0, #1
    beq done_f13
    {r2.load('r1', M4_ACTIVE_FLAG_ADDR)}
    ldrb r1, [r1]
done_f13:
    pop {{r0, pc}}
'''


def assemble_m434_fb(base: bytes | None = None):
    if base is None:
        base = r2.BASE_FILE.read_bytes()
    (m434_img, m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img,
     sections, m434_all_spans, _m434_spans) = m434.assemble_m434(base)
    r2.require(r2.sha(m434_img) == M434_SHA, 'unexpected M4-34 digest')
    stock = r2.STOCK_FILE.read_bytes()
    r2.require(r2.sha(stock) == r2.STOCK_SHA and len(stock) == r2.SIZE, 'wrong stock CP')

    for site_va, orig_hex, label in (
        (SITE_40D118, SITE_40D118_ORIGINAL, 'SITE_40D118'),
        (SITE_40D130, SITE_40D130_ORIGINAL, 'SITE_40D130'),
        (SITE_ACF974, SITE_ACF974_ORIGINAL, 'SITE_ACF974'),
    ):
        n = len(orig_hex) // 2
        r2.require(r2.at(m434_img, site_va, n).hex() == orig_hex,
                   f'unexpected M4-34 bytes at {label} ({site_va:#x})')
        r2.require(r2.at(stock, site_va, n).hex() == orig_hex,
                   f'unexpected stock bytes at {label} ({site_va:#x})')

    s1_code = r2.asm(M4FB_3D7A_ASM, M4FB_3D7A)
    e1._check_thumb(s1_code, M4FB_3D7A, [m41d.M41D_GUARD, ORIG_40D118_CALLEE])
    r2.require(M4FB_3D7A + len(s1_code) == M4FB_0688,
               f'M4FB_0688 alignment drift: {M4FB_3D7A + len(s1_code):#x} != {M4FB_0688:#x}')

    s2_code = r2.asm(M4FB_0688_ASM, M4FB_0688)
    e1._check_thumb(s2_code, M4FB_0688, [m41d.M41D_GUARD, ORIG_40D130_CALLEE])
    r2.require(M4FB_0688 + len(s2_code) == M4FB_FLAG13,
               f'M4FB_FLAG13 alignment drift: {M4FB_0688 + len(s2_code):#x} != {M4FB_FLAG13:#x}')

    s3_code = r2.asm(M4FB_FLAG13_ASM, M4FB_FLAG13)
    e1._check_thumb(s3_code, M4FB_FLAG13, [m41d.M41D_GUARD])

    bl_40d118 = r2.asm(f'bl {M4FB_3D7A:#x}', SITE_40D118)
    bl_40d130 = r2.asm(f'bl {M4FB_0688:#x}', SITE_40D130)
    patch_acf974 = r2.asm(f'bl {M4FB_FLAG13:#x}\nnop\nnop\nnop', SITE_ACF974)
    e1._check_thumb(bl_40d118, SITE_40D118, [M4FB_3D7A])
    e1._check_thumb(bl_40d130, SITE_40D130, [M4FB_0688])
    e1._check_thumb(patch_acf974, SITE_ACF974, [M4FB_FLAG13])
    r2.require(len(bl_40d118) == 4 and len(bl_40d130) == 4 and len(patch_acf974) == 10,
               'unexpected hook patch sizes')

    rx_end = M4FB_FLAG13 + len(s3_code)
    r2.require(0x00119FB8 <= M4FB_3D7A < rx_end <= r2.PAGE + 4096, 'M4-34-FB RX stubs outside blank tail')
    r2.require(all(rx_end <= lo or M4FB_3D7A >= hi for lo, hi, _ in m434_all_spans),
               'overlap with existing RX spans')
    r2.require(r2.at(m434_img, M4FB_3D7A, rx_end - M4FB_3D7A) == bytes(rx_end - M4FB_3D7A),
               'non-zero M4-34 RX slot for M4-34-FB')
    r2.require(r2.at(stock, M4FB_3D7A, rx_end - M4FB_3D7A) == bytes(rx_end - M4FB_3D7A),
               'non-zero stock RX slot for M4-34-FB')

    image = bytearray(m434_img)
    image[M4FB_3D7A - r2.BASE:M4FB_0688 - r2.BASE] = s1_code
    image[M4FB_0688 - r2.BASE:M4FB_FLAG13 - r2.BASE] = s2_code
    image[M4FB_FLAG13 - r2.BASE:rx_end - r2.BASE] = s3_code
    image[SITE_40D118 - r2.BASE:SITE_40D118 - r2.BASE + 4] = bl_40d118
    image[SITE_40D130 - r2.BASE:SITE_40D130 - r2.BASE + 4] = bl_40d130
    image[SITE_ACF974 - r2.BASE:SITE_ACF974 - r2.BASE + 10] = patch_acf974

    m434_fb_spans = [
        (M4FB_3D7A, M4FB_0688, 'm4fb_3d7a_wrapper'),
        (M4FB_0688, M4FB_FLAG13, 'm4fb_0688_wrapper'),
        (M4FB_FLAG13, rx_end, 'm4fb_flag13_wrapper'),
        (SITE_40D118, SITE_40D118 + 4, 'm4fb_site_40d118_bl'),
        (SITE_40D130, SITE_40D130 + 4, 'm4fb_site_40d130_bl'),
        (SITE_ACF974, SITE_ACF974 + 10, 'm4fb_site_acf974_bl'),
    ]
    all_spans = list(m434_all_spans) + m434_fb_spans

    result = bytes(image)
    r2.require(len(result) == r2.SIZE, 'wrong image size')
    r2.require(result[r2.ID_POS:r2.ID_POS + 16].hex() == r2.PAIR_ID, 'compatibility ID changed')
    if M434_FB_SHA is not None:
        r2.require(r2.sha(result) == M434_FB_SHA, f'unexpected assembled M4-34-FB SHA: {r2.sha(result)}')

    for ref_img, expected_sectors, label in (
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

    return (result, m434_img, m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img,
            sections, all_spans, m434_fb_spans)


def build(output, *, acknowledge_experimental=False):
    r2.require(acknowledge_experimental, 'pass --acknowledge-experimental')
    output = Path(output).resolve()
    allowed = OUT_ROOT.resolve()
    r2.require(allowed.parent == (ROOT / 'output').resolve() and allowed.name == OUT_ROOT.name and
               output.parent == allowed, 'choose a new directory directly under output/lens-afc-route2-m434-fb')
    if output.exists():
        raise FileExistsError(output)

    base = r2.BASE_FILE.read_bytes()
    (image, m434_img, m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img,
     sections, all_spans, m434_fb_spans) = assemble_m434_fb(base)
    raw = r2.swap16(image)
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

    sectors_vs_m434 = collect_rollback('rollback-m434', raw_m434, SECTORS_VS_M434)
    sectors_vs_m41d = collect_rollback('rollback-m41d', raw_m41d, SECTORS_VS_M41D)
    sectors_vs_p1 = collect_rollback('rollback-p1', raw_p1, SECTORS_VS_P1)
    sectors_vs_c5r = collect_rollback('rollback-c5r', raw_c5r, SECTORS_VS_C5R)
    sectors_vs_e1 = collect_rollback('rollback-e1', raw_e1, SECTORS_VS_E1)
    sectors_vs_l1 = collect_rollback('rollback-l1', raw_l1, SECTORS_VS_L1)
    sectors_vs_r2 = collect_rollback('rollback-route2', raw_r2, SECTORS_VS_ROUTE2)
    sectors_vs_base = collect_rollback('rollback-90632c7', raw_base, SECTORS_VS_90632C7)

    rx_tail = max(hi for lo, hi, _ in all_spans if lo < 0x128000)
    rx_added = m434_fb_spans[2][1] - m434_fb_spans[0][0]
    meta = dict(
        profile='route2-l1-e1-c5r-p1-m41d-m434-fb-90632c7',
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
        p1_sha256=p1.P1_SHA,
        m41d_sha256=m41d.M41D_SHA,
        m434_sha256=M434_SHA,
        stock_sha256=r2.STOCK_SHA,
        linked_elf_sha256=r2.ELF_SHA,
        appfw_sha256=r2.AP_SHA,
        pilot_sha256=r2.LIB_SHA,
        sections=sections,
        embedded_pair_build_id=r2.PAIR_ID,
        base_normalized_sha256=r2.normalized(base),
        m434_normalized_sha256=r2.normalized(m434_img),
        overlay_normalized_sha256=r2.normalized(image),
        overlay_sha256=r2.sha(image),
        identity='Preserved 90632c7 pair ID. Identify the overlay by full SHA-256 only.',
        m434_fb_policy=(
            'Extends M4-34 at 0x0040D118, 0x0040D130, and 0x00ACF974: during active M=4 '
            'Balanced/Release (60/120 fps) for 0xC583/0xC932 (M41D_GUARD()==1), suppresses '
            '0x00AA3D7A dvcode blanking (clearing [SEQ+0x152C]=0), suppresses 0x00AD0688 '
            'AF Ring slot invalidation (+0x18=3), and preserves [AF_Ring+0x13]=1 across '
            '*(uint8_t*)0x01A136E0 so cmd 0x35 p51c->p04/sens dvcode feeds 0x00AA7A30 PDAF '
            'and the Kalman predictor at 30-60 Hz while maintaining 120/60 fps shutter cadence; '
            'AF (0) priority, M=7/idle, 15/30 fps, and genuine Sony lenses remain 100% untouched'
        ),
        m434_fb_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in m434_fb_spans
        ],
        all_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in all_spans
        ],
        m434_fb_added_rx_bytes=rx_added,
        rx_page_tail=hex(rx_tail),
        rx_page_blank_tail_bytes=r2.PAGE + 4096 - rx_tail,
        m434_fb_sites=[
            dict(va=hex(SITE_40D118), entry=hex(M4FB_3D7A),
                 original=SITE_40D118_ORIGINAL, redirect=r2.at(image, SITE_40D118, 4).hex(),
                 orig_callee=hex(ORIG_40D118_CALLEE)),
            dict(va=hex(SITE_40D130), entry=hex(M4FB_0688),
                 original=SITE_40D130_ORIGINAL, redirect=r2.at(image, SITE_40D130, 4).hex(),
                 orig_callee=hex(ORIG_40D130_CALLEE)),
            dict(va=hex(SITE_ACF974), entry=hex(M4FB_FLAG13),
                 original=SITE_ACF974_ORIGINAL, redirect=r2.at(image, SITE_ACF974, 10).hex(),
                 flag_addr=hex(M4_ACTIVE_FLAG_ADDR)),
        ],
        ospi=dict(payload_only=True, offset=hex(r2.OSPI), byte_order='bswap16', sector_size=4096),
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
    with TemporaryDirectory(dir=allowed, prefix='.route2-m434-fb-') as tmp:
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
        description='Build ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R + P1 + M4-1D + M4-34 + M4-34-FB candidate (offline only)'
    )
    ap.add_argument('--output', type=Path, default=DEFAULT)
    ap.add_argument('--acknowledge-experimental', action='store_true')
    args = ap.parse_args(argv)
    meta = build(args.output, acknowledge_experimental=args.acknowledge_experimental)
    print(json.dumps({
        'output': str(args.output),
        'overlay_sha256': meta['overlay_sha256'],
        'ospi_bswap16_sha256': meta['files']['cpapp-b.ospi-bswap16.bin']['sha256'],
        'm434_fb_added_rx_bytes': meta['m434_fb_added_rx_bytes'],
        'changed_bytes_vs_m434': meta['changed_bytes_vs_m434'],
        'sectors_vs_m434': [s['ospi'] for s in meta['sectors_vs_m434']],
        'changed_bytes_vs_p1': meta['changed_bytes_vs_p1'],
        'sectors_vs_p1': [s['ospi'] for s in meta['sectors_vs_p1']],
        'rx_page_blank_tail_bytes': meta['rx_page_blank_tail_bytes'],
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
