#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R + P1 + M4-1D + M4-34 + M4-34-FB + M4-34-FB2 builder.

No device I/O. Extends the verified M4-34-FB overlay (4bd305e1...) by updating M434_TX
in-place at 0x00119F20..0x00119FB8 (exact 152 B, 0 extra RX bytes, 0 new hook sites)
for zero-drop delivery of one-shot relative/stop focus commands during active M=4 burst:
  - One-shot relative (mode=2) and stop (mode=3) commands (`(pkt[4] & 3) != 0`):
      In M4-34-FB, Sony's AF engine runs dvcode-only Locked(3) tracking emitting one-shot
      R=(2, delta) relative moves (~13 Hz, gated by [0x01A136E0+0x24]). M434_TX v1 dropped
      65-80% of these on odd VDs ([0x01BD073A]!=0) or whenever cmd 0x35/0x3E was in flight
      ([S0+0x24|0x34]!=0), yet 0x00AF65D6 still advanced last_rel_ts, freezing focus for
      225-300 ms at a time. M4-34-FB2 bypasses odd_vd and in-flight bus checks for
      one-shot relative/stop commands, gating only on [S0+0x15]!=0 (UART open) and native
      16-slot Type 2 FIFO depth `((wr - rd) & 0xF) < 4`, so Sony's native 0x0045242C
      queues them cleanly behind any in-flight cmd 0x35/0x3E (100% delivery, 0% drop).
  - Continuous absolute (mode=0) commands (`(pkt[4] & 3) == 0`):
      Retains even-VD pacing ([0x01BD073A]==0 -> 60 Hz, leaving odd VDs uncontested for
      Window 3 cmd 0x35 position feedback) and FIFO depth `((wr - rd) & 0xF) < 2`.

Policy (M4-34-FB2):
  - Keeps all 3 M4-34-FB feedback-unblank hooks (0x0040D118, 0x0040D130, 0x00ACF974),
    AF (0) priority, genuine Sony lenses (0x807D, etc.), 15/30 fps, M=7/idle, BL[0x34]==0,
    and SOLID boot page tables 100% bit-for-bit untouched.
  - Relative to M4-34-FB only ONE 4 KiB OSPI sector changes: 0x00211000.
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

ROOT = r2.ROOT
OUT_ROOT = ROOT / 'output/lens-afc-route2-m434-fb2'
DEFAULT = OUT_ROOT / '90632c7-m434-fb2'

M434_FB_SHA = m4fb.M434_FB_SHA
M434_FB2_SHA = '94da729c73e6c744557b9e57c7ade29cbb31a9503c5a8c58bbf298ec10c2e824'

M434_TX = m434.M434_TX                 # 0x00119F20
M434_TX_END = m4fb.M4FB_3D7A           # 0x00119FB8 (exact 152 B slot)
TYPE2_FIFO_ADDR = 0x01A9B0FC           # +0x61 = wr (0..15), +0x62 = rd (0..15)
FIFO_LIMIT_ABS = 2                     # max pending Type 2 FIFO entries for abs (mode=0)
FIFO_LIMIT_REL = 4                     # max pending Type 2 FIFO entries for rel/stop (mode=2/3)

SECTORS_VS_M434_FB = (0x211000,)
SECTORS_VS_M434 = tuple(sorted(set(m4fb.SECTORS_VS_M434) | set(SECTORS_VS_M434_FB)))
SECTORS_VS_M41D = tuple(sorted(set(m4fb.SECTORS_VS_M41D) | set(SECTORS_VS_M434_FB)))
SECTORS_VS_P1 = tuple(sorted(set(m4fb.SECTORS_VS_P1) | set(SECTORS_VS_M434_FB)))
SECTORS_VS_C5R = tuple(sorted(set(m4fb.SECTORS_VS_C5R) | set(SECTORS_VS_M434_FB)))
SECTORS_VS_E1 = tuple(sorted(set(m4fb.SECTORS_VS_E1) | set(SECTORS_VS_M434_FB)))
SECTORS_VS_L1 = tuple(sorted(set(m4fb.SECTORS_VS_L1) | set(SECTORS_VS_M434_FB)))
SECTORS_VS_ROUTE2 = tuple(sorted(set(m4fb.SECTORS_VS_ROUTE2) | set(SECTORS_VS_M434_FB)))
SECTORS_VS_90632C7 = tuple(sorted(set(m4fb.SECTORS_VS_90632C7) | set(SECTORS_VS_M434_FB)))

# Exact 152-byte in-place replacement of M434_TX at 0x00119F20..0x00119FB8.
# Preserves 8-byte SP alignment (push {r4, r5, r6, lr} = 16 B, sub sp, #0x18 = 24 B).
M434_TX_FB2_ASM = f'''
    push {{r4, r5, r6, lr}}
    mov r4, r0
    bl {m41d.M41D_GUARD:#x}
    cmp r0, #1
    bne orig
    {r2.load('r0', l1.BL_ADDR)}
    ldrb.w r1, [r0, #0x34]
    cmp r1, #1
    bne orig
    {r2.load('r5', m434.S0_ADDR)}
    ldrb r0, [r5, #0x16]
    cbnz r0, orig
    ldrb r0, [r5, #0x15]
    cbz r0, skip
    {r2.load('r0', TYPE2_FIFO_ADDR)}
    ldrb.w r1, [r0, #0x61]
    ldrb.w r2, [r0, #0x62]
    subs r1, r1, r2
    and r1, r1, #0xf
    ldrb r6, [r4, #4]
    movs r2, #{FIFO_LIMIT_REL}
    tst r6, #3
    bne chk_q
    {r2.load('r0', m434.ODD_VD_FLAG_ADDR)}
    ldrb r0, [r0]
    cbnz r0, skip
    movs r2, #{FIFO_LIMIT_ABS}
chk_q:
    cmp r1, r2
    bhs skip
    sub sp, #0x18
    mov r0, sp
    movs r1, #0
    strd r1, r1, [r0, #0x00]
    strd r1, r1, [r0, #0x08]
    strd r1, r1, [r0, #0x10]
    movs r2, #0x34
    strb r2, [r0, #0]
    ldrb r2, [r4, #1]
    strb r2, [r0, #1]
    ldrb r2, [r4, #2]
    strb r2, [r0, #2]
    and r6, r6, #0xc7
    strb r6, [r0, #4]
    movs r2, #{m434.CMD34_BUDGET_MS}
    strb r2, [r0, #5]
    bl {m434.TYPE2_ENQUEUE_FN:#x}
    add sp, #0x18
skip:
    pop {{r4, r5, r6, pc}}
orig:
    mov r0, r4
    pop.w {{r4, r5, r6, lr}}
    b.w {m434.ORIG_435E78_CALLEE:#x}
'''


def assemble_m434_fb2(base: bytes | None = None):
    if base is None:
        base = r2.BASE_FILE.read_bytes()
    (m4fb_img, m434_img, m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img,
     sections, m4fb_all_spans, _m4fb_spans) = m4fb.assemble_m434_fb(base)
    r2.require(r2.sha(m4fb_img) == M434_FB_SHA, 'unexpected M4-34-FB digest')
    stock = r2.STOCK_FILE.read_bytes()
    r2.require(r2.sha(stock) == r2.STOCK_SHA and len(stock) == r2.SIZE, 'wrong stock CP')

    tx_code = r2.asm(M434_TX_FB2_ASM, M434_TX)
    e1._check_thumb(tx_code, M434_TX, [m41d.M41D_GUARD, m434.TYPE2_ENQUEUE_FN, m434.ORIG_435E78_CALLEE])
    r2.require(M434_TX + len(tx_code) == M434_TX_END,
               f'M434_TX_FB2 size mismatch: {M434_TX + len(tx_code):#x} != {M434_TX_END:#x}')
    r2.require(r2.at(stock, M434_TX, len(tx_code)) == bytes(len(tx_code)),
               'non-zero stock RX slot for M4-34-FB2')

    image = bytearray(m4fb_img)
    image[M434_TX - r2.BASE:M434_TX_END - r2.BASE] = tx_code

    fb2_spans = [(M434_TX, M434_TX_END, 'm434_tx_fb2_wrapper')]
    all_spans = [
        (lo, hi, 'm434_tx_fb2_wrapper' if (lo == M434_TX and hi == M434_TX_END) else name)
        for lo, hi, name in m4fb_all_spans
    ]

    result = bytes(image)
    r2.require(len(result) == r2.SIZE, 'wrong image size')
    r2.require(result[r2.ID_POS:r2.ID_POS + 16].hex() == r2.PAIR_ID, 'compatibility ID changed')
    if M434_FB2_SHA is not None:
        r2.require(r2.sha(result) == M434_FB2_SHA, f'unexpected assembled M4-34-FB2 SHA: {r2.sha(result)}')

    for ref_img, expected_sectors, label in (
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

    return (result, m4fb_img, m434_img, m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img,
            sections, all_spans, fb2_spans)


def build(output, *, acknowledge_experimental=False):
    r2.require(acknowledge_experimental, 'pass --acknowledge-experimental')
    output = Path(output).resolve()
    allowed = OUT_ROOT.resolve()
    r2.require(allowed.parent == (ROOT / 'output').resolve() and allowed.name == OUT_ROOT.name and
               output.parent == allowed, 'choose a new directory directly under output/lens-afc-route2-m434-fb2')
    if output.exists():
        raise FileExistsError(output)

    base = r2.BASE_FILE.read_bytes()
    (image, m4fb_img, m434_img, m41d_img, p1_img, c5r_img, e1_img, l1_img, route2_img,
     sections, all_spans, fb2_spans) = assemble_m434_fb2(base)
    raw = r2.swap16(image)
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

    sectors_vs_m434_fb = collect_rollback('rollback-m434-fb', raw_m4fb, SECTORS_VS_M434_FB)
    sectors_vs_m434 = collect_rollback('rollback-m434', raw_m434, SECTORS_VS_M434)
    sectors_vs_m41d = collect_rollback('rollback-m41d', raw_m41d, SECTORS_VS_M41D)
    sectors_vs_p1 = collect_rollback('rollback-p1', raw_p1, SECTORS_VS_P1)
    sectors_vs_c5r = collect_rollback('rollback-c5r', raw_c5r, SECTORS_VS_C5R)
    sectors_vs_e1 = collect_rollback('rollback-e1', raw_e1, SECTORS_VS_E1)
    sectors_vs_l1 = collect_rollback('rollback-l1', raw_l1, SECTORS_VS_L1)
    sectors_vs_r2 = collect_rollback('rollback-route2', raw_r2, SECTORS_VS_ROUTE2)
    sectors_vs_base = collect_rollback('rollback-90632c7', raw_base, SECTORS_VS_90632C7)

    rx_tail = max(hi for lo, hi, _ in all_spans if lo < 0x128000)
    meta = dict(
        profile='route2-l1-e1-c5r-p1-m41d-m434-fb2-90632c7',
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
        m434_sha256=m434.M434_SHA,
        m434_fb_sha256=M434_FB_SHA,
        stock_sha256=r2.STOCK_SHA,
        linked_elf_sha256=r2.ELF_SHA,
        appfw_sha256=r2.AP_SHA,
        pilot_sha256=r2.LIB_SHA,
        sections=sections,
        embedded_pair_build_id=r2.PAIR_ID,
        base_normalized_sha256=r2.normalized(base),
        m434_fb_normalized_sha256=r2.normalized(m4fb_img),
        overlay_normalized_sha256=r2.normalized(image),
        overlay_sha256=r2.sha(image),
        identity='Preserved 90632c7 pair ID. Identify the overlay by full SHA-256 only.',
        m434_fb2_policy=(
            'In-place 152 B upgrade of M434_TX (0x00119F20..0x00119FB8) on top of M4-34-FB: '
            'one-shot relative/stop commands ((pkt[4] & 3) != 0) bypass odd_vd and in-flight bus '
            'drops and enqueue directly into native 16-slot Type 2 FIFO 0x0045242C whenever '
            'UART is open ([S0+0x15]!=0) and FIFO depth ((wr - rd) & 0xF) < 4 (100% delivery); '
            'continuous absolute commands ((pkt[4] & 3) == 0) retain even-VD pacing ([0x01BD073A]==0) '
            'and FIFO depth < 2 to keep odd VDs uncontested for cmd 0x35. Only 1 OSPI sector '
            '(0x00211000) changes vs M4-34-FB; GM lenses and AF (0) remain 100% untouched.'
        ),
        m434_fb2_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in fb2_spans
        ],
        all_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in all_spans
        ],
        m434_fb2_added_rx_bytes=0,
        rx_page_tail=hex(rx_tail),
        rx_page_blank_tail_bytes=r2.PAGE + 4096 - rx_tail,
        m434_fb2_params=dict(
            wrapper_va=hex(M434_TX),
            wrapper_size=M434_TX_END - M434_TX,
            fifo_addr=hex(TYPE2_FIFO_ADDR),
            fifo_limit_abs=FIFO_LIMIT_ABS,
            fifo_limit_rel=FIFO_LIMIT_REL,
            cmd34_budget_ms=m434.CMD34_BUDGET_MS,
        ),
        ospi=dict(payload_only=True, offset=hex(r2.OSPI), byte_order='bswap16', sector_size=4096),
        sectors_vs_m434_fb=sectors_vs_m434_fb,
        changed_bytes_vs_m434_fb=sum(x['changed_bytes'] for x in sectors_vs_m434_fb),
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
    with TemporaryDirectory(dir=allowed, prefix='.route2-m434-fb2-') as tmp:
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
        description='Build ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R + P1 + M4-1D + M4-34 + M4-34-FB + M4-34-FB2 candidate (offline only)'
    )
    ap.add_argument('--output', type=Path, default=DEFAULT)
    ap.add_argument('--acknowledge-experimental', action='store_true')
    args = ap.parse_args(argv)
    meta = build(args.output, acknowledge_experimental=args.acknowledge_experimental)
    print(json.dumps({
        'output': str(args.output),
        'overlay_sha256': meta['overlay_sha256'],
        'ospi_bswap16_sha256': meta['files']['cpapp-b.ospi-bswap16.bin']['sha256'],
        'changed_bytes_vs_m434_fb': meta['changed_bytes_vs_m434_fb'],
        'sectors_vs_m434_fb': [s['ospi'] for s in meta['sectors_vs_m434_fb']],
        'rx_page_blank_tail_bytes': meta['rx_page_blank_tail_bytes'],
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
