#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R + P1 + M4-1D + M4-34 builder.

No device I/O. Extends the verified Route 2 + L1 + E1 + C5R + P1 + M4-1D overlay
(9cddf666...) by redirecting 0x00435E0C's enqueue call (0x00435E78: bl 0x00AF12CA)
to M434_TX (0x00119F20) during active M=4 high-speed burst (State 0x11, S0+0x16==0):
  - 0x00435E78 (BL 0x00119F20): replaces BL 0x00AF12CA inside 0x00435E0C.
  - 0x00119F20 (M434_TX):
      1. Delegates through verified M41D_GUARD (0x00119E80): third-party 0xC583/0xC932,
         AF-C, 60/120 fps, BL[0x1D]==1, BL[0x43/0x4A/0x6B]==0, S0+0x10==4,
         [0x01AAFBE0]==0, M in {3, 4}, double-validated Sync ptr, Sync+0x848 in {1, 2}.
      2. Requires BL[0x34]==1 (never forges undeclared cmd 0x34) and S0+0x16==0
         (State 0x11 Type 2 active). Otherwise tail-jumps to native 0x00AF12CA.
      3. Self-pacing & cmd 0x35 anti-starvation gates: requires [S0+0x15]!=0 (UART open),
         [0x01BD073A]==0 (even VD only; odd VDs remain 100% uncontested for Window 3
         cmd 0x35 encoder position feedback and Window 1 aperture), [S0+0x21]==0
         (TX DMA idle), ([S0+0x24] | [S0+0x34])==0 (no in-flight Type 2/3), and
         0x00B26DF2()==0 (async queue empty). Otherwise skips without touching 0x013B5128.
      4. Maps the 5-byte cmd 0x1D packet 1:1 into Sony's native 24-byte cmd 0x34
         (pos_lo/pos_hi preserved, flags = pkt[4] & 0xC7 -> 0x00 abs / 0x06 rel / 0x03 stop,
         budget_ms = 6, trailing 18 bytes zero) and submits via native 0x0045242C(buf, NULL).
         NULL callback is natively safe in both Type 2 RX (0x004517AE) and Timeout
         (0x00452634), never triggers Event 7 / B190C8, and never enters FocusWait.

Policy (M4-34):
  - AF-C Priority == 0 (AF): 100% untouched Mode 1 + E1 + C5R behavior.
  - AF-C Priority == 1 (Release) or 2 (Balanced) at 60/120 fps for 0xC583/0xC932:
    keeps M=4 non-blocking 120/60 fps shutter cadence while transmitting live focus
    updates over State 0x11 Type 2 cmd 0x34 (60-120 Hz @ 120 fps) without starving
    Window 3 cmd 0x35 position feedback (60 Hz @ 120 fps).
  - Genuine Sony lenses (0x807D, etc.), 15/30 fps, M=7/idle (S0+0x16==1), and SOLID
    boot page tables remain 100% bit-for-bit untouched.
  - Relative to M4-1D v1 only 2 OSPI 4 KiB sectors change (0x00211000, 0x0052D000).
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

ROOT = r2.ROOT
OUT_ROOT = ROOT / 'output/lens-afc-route2-m434'
DEFAULT = OUT_ROOT / '90632c7-m434'

M41D_SHA = m41d.M41D_SHA
M434_SHA = '1aeab953d35c2d70362ef6459746d09b8071bb034c1f63a897138c1e81f7a518'

SITE_435E78 = 0x00435E78
SITE_435E78_ORIGINAL = 'bbf227f2'  # bl #0x00af12ca
ORIG_435E78_CALLEE = 0x00AF12CA

M434_TX = 0x00119F20

S0_ADDR = m41d.S0_ADDR             # 0x01AAF30C
ODD_VD_FLAG_ADDR = 0x01BD073A      # toggled in 0x0044AF5A; Window 3 cmd 0x35 runs when == 1
ASYNC_NONEMPTY_FN = 0x00B26DF2     # returns 1 if 16-slot Type 2 async queue 0x01A9B0FC non-empty
TYPE2_ENQUEUE_FN = 0x0045242C      # native State 0x11 Type 2 enqueue (requires S0+0x16==0)
CMD34_BUDGET_MS = 6                # hardware-proven on Sigma 0xC583 in C5R

SECTORS_VS_M41D = (0x211000, 0x52D000)
SECTORS_VS_P1 = tuple(sorted(set(m41d.SECTORS_VS_P1) | set(SECTORS_VS_M41D)))
SECTORS_VS_C5R = tuple(sorted(set(m41d.SECTORS_VS_C5R) | set(SECTORS_VS_M41D)))
SECTORS_VS_E1 = tuple(sorted(set(m41d.SECTORS_VS_E1) | set(SECTORS_VS_M41D)))
SECTORS_VS_L1 = tuple(sorted(set(m41d.SECTORS_VS_L1) | set(SECTORS_VS_M41D)))
SECTORS_VS_ROUTE2 = tuple(sorted(set(m41d.SECTORS_VS_ROUTE2) | set(SECTORS_VS_M41D)))
SECTORS_VS_90632C7 = tuple(sorted(set(m41d.SECTORS_VS_90632C7) | set(SECTORS_VS_M41D)))

# AAPCS wrapper called from 0x00435E78 with r0 = ptr to 5-byte cmd 0x1D packet.
# Preserves 8-byte stack alignment (push {r4, r5, r6, lr} = 16 B, sub sp, #0x18 = 24 B).
M434_TX_ASM = f'''
    push {{r4, r5, r6, lr}}
    mov r4, r0
    bl {m41d.M41D_GUARD:#x}
    cmp r0, #1
    bne orig
    {r2.load('r0', l1.BL_ADDR)}
    ldrb.w r1, [r0, #0x34]
    cmp r1, #1
    bne orig
    {r2.load('r5', S0_ADDR)}
    ldrb.w r0, [r5, #0x16]
    cbnz r0, orig
    ldrb.w r0, [r5, #0x15]
    cbz r0, skip
    {r2.load('r0', ODD_VD_FLAG_ADDR)}
    ldrb r0, [r0]
    cbnz r0, skip
    ldrb.w r0, [r5, #0x21]
    cbnz r0, skip
    ldr r0, [r5, #0x24]
    ldr r1, [r5, #0x34]
    orrs r0, r1
    bne skip
    bl {ASYNC_NONEMPTY_FN:#x}
    cbnz r0, skip
    sub sp, #0x18
    movs r0, #0
    strd r0, r0, [sp, #0x00]
    strd r0, r0, [sp, #0x08]
    strd r0, r0, [sp, #0x10]
    movs r0, #0x34
    strb.w r0, [sp, #0]
    ldrb r0, [r4, #1]
    strb.w r0, [sp, #1]
    ldrb r0, [r4, #2]
    strb.w r0, [sp, #2]
    ldrb r0, [r4, #4]
    and r0, r0, #0xc7
    strb.w r0, [sp, #4]
    movs r0, #{CMD34_BUDGET_MS}
    strb.w r0, [sp, #5]
    mov r0, sp
    movs r1, #0
    bl {TYPE2_ENQUEUE_FN:#x}
    add sp, #0x18
skip:
    pop {{r4, r5, r6, pc}}
orig:
    mov r0, r4
    pop.w {{r4, r5, r6, lr}}
    b.w {ORIG_435E78_CALLEE:#x}
'''


def assemble_m434(base: bytes | None = None):
    if base is None:
        base = r2.BASE_FILE.read_bytes()
    (m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img,
     sections, m41d_all_spans, _m41d_spans) = m41d.assemble_m41d(base)
    r2.require(r2.sha(m41d_img) == M41D_SHA, 'unexpected M4-1D digest')
    stock = r2.STOCK_FILE.read_bytes()
    r2.require(r2.sha(stock) == r2.STOCK_SHA and len(stock) == r2.SIZE, 'wrong stock CP')

    r2.require(r2.at(m41d_img, SITE_435E78, 4).hex() == SITE_435E78_ORIGINAL,
               f'unexpected M4-1D bytes at SITE_435E78 ({SITE_435E78:#x})')
    r2.require(r2.at(stock, SITE_435E78, 4).hex() == SITE_435E78_ORIGINAL,
               f'unexpected stock bytes at SITE_435E78 ({SITE_435E78:#x})')

    tx_code = r2.asm(M434_TX_ASM, M434_TX)
    e1._check_thumb(tx_code, M434_TX, [m41d.M41D_GUARD, ASYNC_NONEMPTY_FN, TYPE2_ENQUEUE_FN, ORIG_435E78_CALLEE])

    bl_tx = r2.asm(f'bl {M434_TX:#x}', SITE_435E78)
    e1._check_thumb(bl_tx, SITE_435E78, [M434_TX])
    r2.require(len(bl_tx) == 4, 'SITE_435E78 BL redirect must be 4 bytes')

    rx_end = M434_TX + len(tx_code)
    r2.require(0x00119F1E <= M434_TX < rx_end <= r2.PAGE + 4096, 'M4-34 RX stub outside blank tail')
    r2.require(all(rx_end <= lo or M434_TX >= hi for lo, hi, _ in m41d_all_spans), 'overlap with existing RX spans')
    r2.require(r2.at(m41d_img, M434_TX, len(tx_code)) == bytes(len(tx_code)), 'non-zero M4-1D RX slot for M4-34')
    r2.require(r2.at(stock, M434_TX, len(tx_code)) == bytes(len(tx_code)), 'non-zero stock RX slot for M4-34')

    image = bytearray(m41d_img)
    image[M434_TX - r2.BASE:rx_end - r2.BASE] = tx_code
    image[SITE_435E78 - r2.BASE:SITE_435E78 - r2.BASE + 4] = bl_tx

    m434_spans = [
        (M434_TX, rx_end, 'm434_tx_wrapper'),
        (SITE_435E78, SITE_435E78 + 4, 'm434_site_435e78_bl'),
    ]
    all_spans = list(m41d_all_spans) + m434_spans

    result = bytes(image)
    r2.require(len(result) == r2.SIZE, 'wrong image size')
    r2.require(result[r2.ID_POS:r2.ID_POS + 16].hex() == r2.PAIR_ID, 'compatibility ID changed')
    if M434_SHA is not None:
        r2.require(r2.sha(result) == M434_SHA, f'unexpected assembled M4-34 SHA: {r2.sha(result)}')

    for ref_img, expected_sectors, label in (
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

    return result, m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img, sections, all_spans, m434_spans


def build(output, *, acknowledge_experimental=False):
    r2.require(acknowledge_experimental, 'pass --acknowledge-experimental')
    output = Path(output).resolve()
    allowed = OUT_ROOT.resolve()
    r2.require(allowed.parent == (ROOT / 'output').resolve() and allowed.name == OUT_ROOT.name and
               output.parent == allowed, 'choose a new directory directly under output/lens-afc-route2-m434')
    if output.exists():
        raise FileExistsError(output)

    base = r2.BASE_FILE.read_bytes()
    (image, m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img,
     sections, all_spans, m434_spans) = assemble_m434(base)
    raw = r2.swap16(image)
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

    sectors_vs_m41d = collect_rollback('rollback-m41d', raw_m41d, SECTORS_VS_M41D)
    sectors_vs_p1 = collect_rollback('rollback-p1', raw_p1, SECTORS_VS_P1)
    sectors_vs_c5r = collect_rollback('rollback-c5r', raw_c5r, SECTORS_VS_C5R)
    sectors_vs_e1 = collect_rollback('rollback-e1', raw_e1, SECTORS_VS_E1)
    sectors_vs_l1 = collect_rollback('rollback-l1', raw_l1, SECTORS_VS_L1)
    sectors_vs_r2 = collect_rollback('rollback-route2', raw_r2, SECTORS_VS_ROUTE2)
    sectors_vs_base = collect_rollback('rollback-90632c7', raw_base, SECTORS_VS_90632C7)

    rx_tail = max(hi for lo, hi, _ in all_spans if lo < 0x128000)
    rx_added = m434_spans[0][1] - m434_spans[0][0]
    meta = dict(
        profile='route2-l1-e1-c5r-p1-m41d-m434-90632c7',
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
        m41d_sha256=M41D_SHA,
        stock_sha256=r2.STOCK_SHA,
        linked_elf_sha256=r2.ELF_SHA,
        appfw_sha256=r2.AP_SHA,
        pilot_sha256=r2.LIB_SHA,
        sections=sections,
        embedded_pair_build_id=r2.PAIR_ID,
        base_normalized_sha256=r2.normalized(base),
        m41d_normalized_sha256=r2.normalized(m41d_img),
        overlay_normalized_sha256=r2.normalized(image),
        overlay_sha256=r2.sha(image),
        identity='Preserved 90632c7 pair ID. Identify the overlay by full SHA-256 only.',
        m434_policy=(
            'Extends M4-1D at 0x00435E78: during active M=4 State 0x11 (S0+0x16==0) for 0xC583/0xC932 '
            'in Balanced/Release (60/120 fps), converts 0x00435E0C cmd 0x1D into native 24 B cmd 0x34 '
            '(flags = pkt[4] & 0xC7, budget_ms = 6, cb = NULL) via 0x0045242C (Type 2) on even VDs '
            '([0x01BD073A]==0) when UART/queue idle ([S0+0x15]!=0, [S0+0x21]==0, [S0+0x24|0x34]==0, '
            'B26DF2()==0); odd VDs yield 100% to Window 3 cmd 0x35 position feedback and Window 1 aperture; '
            'AF (0) priority, M=7/idle (S0+0x16!=0), BL[0x34]==0, and genuine Sony lenses remain bit-for-bit untouched'
        ),
        m434_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in m434_spans
        ],
        all_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in all_spans
        ],
        m434_added_rx_bytes=rx_added,
        rx_page_tail=hex(rx_tail),
        rx_page_blank_tail_bytes=r2.PAGE + 4096 - rx_tail,
        m434_sites=[
            dict(va=hex(SITE_435E78), entry=hex(M434_TX),
                 original=SITE_435E78_ORIGINAL, redirect=r2.at(image, SITE_435E78, 4).hex(),
                 orig_callee=hex(ORIG_435E78_CALLEE)),
        ],
        m434_params=dict(
            wrapper_va=hex(M434_TX),
            guard_va=hex(m41d.M41D_GUARD),
            s0_addr=hex(S0_ADDR),
            odd_vd_flag_addr=hex(ODD_VD_FLAG_ADDR),
            async_nonempty_fn=hex(ASYNC_NONEMPTY_FN),
            type2_enqueue_fn=hex(TYPE2_ENQUEUE_FN),
            cmd34_budget_ms=CMD34_BUDGET_MS,
            cmd34_flags_mask='0xc7',
            cmd34_callback='0x0',
        ),
        ospi=dict(payload_only=True, offset=hex(r2.OSPI), byte_order='bswap16', sector_size=4096),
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
    with TemporaryDirectory(dir=allowed, prefix='.route2-m434-') as tmp:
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
        description='Build ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R + P1 + M4-1D + M4-34 candidate (offline only)'
    )
    ap.add_argument('--output', type=Path, default=DEFAULT)
    ap.add_argument('--acknowledge-experimental', action='store_true')
    args = ap.parse_args(argv)
    meta = build(args.output, acknowledge_experimental=args.acknowledge_experimental)
    print(json.dumps({
        'output': str(args.output),
        'overlay_sha256': meta['overlay_sha256'],
        'ospi_bswap16_sha256': meta['files']['cpapp-b.ospi-bswap16.bin']['sha256'],
        'm434_added_rx_bytes': meta['m434_added_rx_bytes'],
        'changed_bytes_vs_m41d': meta['changed_bytes_vs_m41d'],
        'sectors_vs_m41d': [s['ospi'] for s in meta['sectors_vs_m41d']],
        'changed_bytes_vs_p1': meta['changed_bytes_vs_p1'],
        'sectors_vs_p1': [s['ospi'] for s in meta['sectors_vs_p1']],
        'rx_page_blank_tail_bytes': meta['rx_page_blank_tail_bytes'],
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
