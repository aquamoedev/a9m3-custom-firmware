#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R + P1 (AF-C priority split) builder.

No device I/O. Extends the exact verified Route 2 + L1 + E1 + C5R overlay
(68b18dee...) with a 50-byte AF-C priority gate at 0x00119E40 called from
0x001197CE (inside the L1 wrapper):
  - AF-C Priority == 0 (AF): keeps Mode 1 + E1 + C5R real cmd 0x34 tracking
    at 60/120 fps for declared third-party lenses (0xC583, 0xC932).
  - AF-C Priority == 1 (Release) or 2 (Balanced): skips L1 Mode-1 override at
    60/120 fps so third-party lenses run the Route 2 high-speed path.
  - 15/30 fps, genuine Sony lenses (0x807D, etc.), and all other guards remain
    untouched; relative to C5R only OSPI sector 0x00211000 changes (48 bytes).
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

ROOT = r2.ROOT
OUT_ROOT = ROOT / 'output/lens-afc-route2-p1'
DEFAULT = OUT_ROOT / '90632c7-p1'

C5R_SHA = c5r.C5R_SHA
P1_SHA = '64a4fe3ccf0aba07fcdc141431dcd0dc684cc3078c8de8222cf38c21ad1bb7e8'

SITE_L1_CALL = 0x001197CE
SITE_L1_CALL_ORIGINAL = '00f07ff8'  # bl #0x1198d0
P1_PRIO_GUARD = 0x00119E40

SYNC_PTR_ADDR = 0x016BEBA0
SYNC_MAIN_ADDR = 0x017C9D00
SYNC_AFC_PRIO_OFF = 0x848
SYNC_AFC_PRIO_ADDR = SYNC_MAIN_ADDR + SYNC_AFC_PRIO_OFF  # 0x017CA548

SECTORS_VS_C5R = (0x211000,)
SECTORS_VS_E1 = c5r.SECTORS_VS_E1
SECTORS_VS_L1 = c5r.SECTORS_VS_L1
SECTORS_VS_ROUTE2 = c5r.SECTORS_VS_ROUTE2
SECTORS_VS_90632C7 = c5r.SECTORS_VS_90632C7

# Called from L1 wrapper (0x001197CE) with caller scratch regs & APSR already saved.
# Runs verified L1_GUARD (0x001198D0) first so GM exits before any priority read,
# preserves nominal interval in r1, double-validates *[0x016BEBA0] == 0x017C9D00,
# and only allows Mode-1 override when Sync+0x848 == 0 (AF_C_PRIORITY_SETUP_AF).
P1_PRIO_GUARD_ASM = f'''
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
original:
    movs r0,#0
done:
    pop {{r4,pc}}
'''


def assemble_p1(base: bytes | None = None):
    if base is None:
        base = r2.BASE_FILE.read_bytes()
    c5r_img, e1_img, l1_img, route2_img, sections, c5r_all_spans, _ = c5r.assemble_c5r(base)
    r2.require(r2.sha(c5r_img) == C5R_SHA, 'unexpected Route 2 + L1 + E1 + C5R digest')
    stock = r2.STOCK_FILE.read_bytes()
    r2.require(r2.sha(stock) == r2.STOCK_SHA and len(stock) == r2.SIZE, 'wrong stock CP')

    r2.require(r2.at(c5r_img, SITE_L1_CALL, 4).hex() == SITE_L1_CALL_ORIGINAL,
               f'unexpected bytes at {SITE_L1_CALL:#x}')
    r2.require(r2.at(stock, SITE_L1_CALL, 4) == bytes(4),
               f'non-zero stock RX slot at {SITE_L1_CALL:#x}')

    bl_call = r2.asm(f'bl {P1_PRIO_GUARD:#x}', SITE_L1_CALL)
    e1._check_thumb(bl_call, SITE_L1_CALL, [P1_PRIO_GUARD])
    r2.require(len(bl_call) == 4, 'SITE_L1_CALL BL redirect must be 4 bytes')

    guard_code = r2.asm(P1_PRIO_GUARD_ASM, P1_PRIO_GUARD)
    e1._check_thumb(guard_code, P1_PRIO_GUARD, [l1.L1_GUARD])
    end = P1_PRIO_GUARD + len(guard_code)
    r2.require(guard_code and P1_PRIO_GUARD % 2 == 0 and end % 2 == 0, 'invalid Thumb span p1_prio_guard')
    r2.require(0x00119E32 <= P1_PRIO_GUARD < end <= r2.PAGE + 4096, 'p1_prio_guard outside RX tail')
    r2.require(all(end <= lo or P1_PRIO_GUARD >= hi for lo, hi, _ in c5r_all_spans), 'overlap p1_prio_guard')
    r2.require(r2.at(c5r_img, P1_PRIO_GUARD, len(guard_code)) == bytes(len(guard_code)),
               'non-zero C5R RX slot p1_prio_guard')
    r2.require(r2.at(stock, P1_PRIO_GUARD, len(guard_code)) == bytes(len(guard_code)),
               'non-zero stock RX slot p1_prio_guard')

    image = bytearray(c5r_img)
    image[SITE_L1_CALL - r2.BASE:SITE_L1_CALL - r2.BASE + 4] = bl_call
    image[P1_PRIO_GUARD - r2.BASE:end - r2.BASE] = guard_code

    p1_spans = [
        (SITE_L1_CALL, SITE_L1_CALL + 4, 'p1_l1_call_redirect'),
        (P1_PRIO_GUARD, end, 'p1_afc_priority_guard'),
    ]
    all_spans = list(c5r_all_spans) + [(P1_PRIO_GUARD, end, 'p1_afc_priority_guard')]

    result = bytes(image)
    r2.require(len(result) == r2.SIZE, 'wrong image size')
    r2.require(result[r2.ID_POS:r2.ID_POS + 16].hex() == r2.PAIR_ID, 'compatibility ID changed')
    r2.require(r2.sha(result) == P1_SHA, f'unexpected assembled P1 SHA: {r2.sha(result)}')

    changed_c5r = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                        if c5r_img[i:i + 4096] != result[i:i + 4096])
    r2.require(changed_c5r == SECTORS_VS_C5R, f'unexpected sectors vs C5R: {[hex(s) for s in changed_c5r]}')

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

    return result, c5r_img, e1_img, l1_img, route2_img, sections, all_spans, p1_spans


def build(output, *, acknowledge_experimental=False):
    r2.require(acknowledge_experimental, 'pass --acknowledge-experimental')
    output = Path(output).resolve()
    allowed = OUT_ROOT.resolve()
    r2.require(allowed.parent == (ROOT / 'output').resolve() and allowed.name == OUT_ROOT.name and
               output.parent == allowed, 'choose a new directory directly under output/lens-afc-route2-p1')
    if output.exists():
        raise FileExistsError(output)

    base = r2.BASE_FILE.read_bytes()
    image, c5r_img, e1_img, l1_img, route2_img, sections, all_spans, p1_spans = assemble_p1(base)
    raw = r2.swap16(image)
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

    sectors_vs_c5r = collect_rollback('rollback-c5r', raw_c5r, SECTORS_VS_C5R)
    sectors_vs_e1 = collect_rollback('rollback-e1', raw_e1, SECTORS_VS_E1)
    sectors_vs_l1 = collect_rollback('rollback-l1', raw_l1, SECTORS_VS_L1)
    sectors_vs_r2 = collect_rollback('rollback-route2', raw_r2, SECTORS_VS_ROUTE2)
    sectors_vs_base = collect_rollback('rollback-90632c7', raw_base, SECTORS_VS_90632C7)

    rx_tail = max(hi for lo, hi, _ in all_spans if lo < 0x128000)
    meta = dict(
        profile='route2-l1-e1-c5r-p1-90632c7',
        target='ILCE-9M3 4.00',
        experimental=True,
        hardware_ready=False,
        afc_120fps_measured=False,
        camera_writes=0,
        base_sha256=r2.BASE_SHA,
        route2_sha256=r2.OVERLAY_SHA,
        l1_sha256=e1.L1_SHA,
        e1_sha256=e1.E1_SHA,
        c5r_sha256=C5R_SHA,
        stock_sha256=r2.STOCK_SHA,
        linked_elf_sha256=r2.ELF_SHA,
        appfw_sha256=r2.AP_SHA,
        pilot_sha256=r2.LIB_SHA,
        sections=sections,
        embedded_pair_build_id=r2.PAIR_ID,
        base_normalized_sha256=r2.normalized(base),
        c5r_normalized_sha256=r2.normalized(c5r_img),
        overlay_normalized_sha256=r2.normalized(image),
        overlay_sha256=r2.sha(image),
        identity='Preserved 90632c7 pair ID. Identify the overlay by full SHA-256 only.',
        p1_policy=(
            'At 60/120 fps for 0xC583/0xC932: Sync+0x848==0 (AF priority) keeps Mode 1 + E1 + C5R; '
            'Sync+0x848==1 (Release) or 2 (Balanced) restores Route 2 high-speed path; '
            '15/30 fps and genuine Sony lenses untouched'
        ),
        p1_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in p1_spans
        ],
        all_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in all_spans
        ],
        p1_added_rx_bytes=p1_spans[1][1] - p1_spans[1][0],
        rx_page_tail=hex(rx_tail),
        rx_page_blank_tail_bytes=r2.PAGE + 4096 - rx_tail,
        p1_site=dict(
            va=hex(SITE_L1_CALL), entry=hex(P1_PRIO_GUARD),
            original=SITE_L1_CALL_ORIGINAL, redirect=r2.at(image, SITE_L1_CALL, 4).hex(),
            sync_ptr=hex(SYNC_PTR_ADDR), sync_main=hex(SYNC_MAIN_ADDR),
            afc_prio_addr=hex(SYNC_AFC_PRIO_ADDR), allowed_mode1_priorities=[0],
        ),
        ospi=dict(payload_only=True, offset=hex(r2.OSPI), byte_order='bswap16', sector_size=4096),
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
    with TemporaryDirectory(dir=allowed, prefix='.route2-p1-') as tmp:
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
    ap = argparse.ArgumentParser(description='Build ILCE-9M3 4.00 Route 2 + L1 + E1 + C5R + P1 candidate (offline only)')
    ap.add_argument('--output', type=Path, default=DEFAULT)
    ap.add_argument('--acknowledge-experimental', action='store_true')
    args = ap.parse_args(argv)
    meta = build(args.output, acknowledge_experimental=args.acknowledge_experimental)
    print(json.dumps({
        'output': str(args.output),
        'overlay_sha256': meta['overlay_sha256'],
        'p1_added_rx_bytes': meta['p1_added_rx_bytes'],
        'changed_bytes_vs_c5r': meta['changed_bytes_vs_c5r'],
        'sectors_vs_c5r': [s['ospi'] for s in meta['sectors_vs_c5r']],
        'rx_page_blank_tail_bytes': meta['rx_page_blank_tail_bytes'],
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
