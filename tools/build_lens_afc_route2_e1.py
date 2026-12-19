#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 Route 2 + L1 + E1 (BB1F7C slow end-gate) builder.

No device I/O. Extends the exact verified Route 2 + L1 overlay (bbe0aafd...)
with a strictly third-party-guarded wrapper at 0x00BB1FB8 (BL 0x00119C40 ->
0x00119B80 -> 0x001198D0) so declared third-party lenses (0xC583, 0xC932) run
the native BD4542 -> B48D28 -> cmd 0x19 / evt4 activation path in Mode 1 at
60/120 fps while genuine Sony lenses remain bit-for-bit on native BD48B0.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

import build_lens_afc_route2 as r2
import build_lens_afc_route2_l1 as l1

ROOT = r2.ROOT
OUT_ROOT = ROOT / 'output/lens-afc-route2-e1'
DEFAULT = OUT_ROOT / '90632c7-e1'

L1_SHA = 'bbe0aafde6bb2c65573c38e1f1af62e3969573a92468694abf0d90f2111fdee6'
E1_SHA = 'cdfe9b80bb5d77bd61ebee87e955208bf3d4dfa6f9931473cbbca2c8efda623d'

SITE_END = 0x00BB1FB8
SITE_END_ORIGINAL = '22f07afc'  # bl #0xbd48b0
E_GUARD = 0x00119B80
E_END_WRAP = 0x00119C40

ORIG_FAST_END = 0x00BD48B0
SLOW_END = 0x00BD4542
SLOW_END_CB = 0x00BB1FDB

FP_C1_ADDR = 0x01B03109
Z_FLAG_ADDR = 0x01A136E0
H_4A_ADDR = 0x01AA50E8 + 0x4A

SECTORS_VS_L1 = (0x211000, 0xCA9000)
SECTORS_VS_ROUTE2 = (0x211000, 0x5F2000, 0xCA9000)
SECTORS_VS_90632C7 = tuple(sorted(set(l1.SECTORS_VS_90632C7) | set(SECTORS_VS_L1)))

E_SHARED_GUARD_ASM = f'''
    push {{r4,lr}}
    mov r4,r0
    bl {l1.L1_GUARD:#x}
    cmp r0,#1
    bne reject
    ldr.w r2,[r4,#0x9d4]
    cmp r2,r1
    bne reject
    ldr.w r2,[r4,#0xbcc]
    cmp r2,#4
    bne reject
    {r2.load('r0', FP_C1_ADDR)}
    ldrb r2,[r0]
    cmp r2,#0
    bne reject
    {r2.load('r0', l1.MODE_ADDR)}
    ldr r2,[r0]
    cmp r2,#1
    bne reject
    {r2.load('r0', Z_FLAG_ADDR)}
    ldrb r2,[r0]
    cmp r2,#0
    bne reject
    {r2.load('r0', l1.BL_ADDR)}
    ldrb r1,[r0,#0x19]
    cmp r1,#1
    bne reject
    {r2.load('r2', H_4A_ADDR)}
    ldrb r2,[r2]
    cbz r2,accept
    ldrb r2,[r0,#0x3e]
    cmp r2,#1
    bne reject
accept:
    movs r0,#1
    pop {{r4,pc}}
reject:
    movs r0,#0
    pop {{r4,pc}}
'''

E_END_WRAP_ASM = f'''
    push.w {{r0,r1,r2,r3,r12,lr}}
    mrs r12, apsr
    push.w {{r4,r12}}
    bl {E_GUARD:#x}
    cmp r0,#1
    bne fallback
    {r2.load('r1', SLOW_END_CB)}
    str r1,[sp,#12]
    pop.w {{r4,r12}}
    msr APSR_nzcvqg,r12
    pop.w {{r0,r1,r2,r3,r12,lr}}
    b.w {SLOW_END:#x}
fallback:
    pop.w {{r4,r12}}
    msr APSR_nzcvqg,r12
    pop.w {{r0,r1,r2,r3,r12,lr}}
    b.w {ORIG_FAST_END:#x}
'''


def _check_thumb(code: bytes, va: int, expected_ext: list[int]) -> None:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    ops = list(md.disasm(code, va))
    r2.require(sum(op.size for op in ops) == len(code), f'incomplete decode at {va:#x}')
    ext = [int(op.op_str[1:], 0) for op in ops if op.mnemonic in ('bl', 'b.w')]
    r2.require(ext == expected_ext, f'unexpected targets at {va:#x}: {ext} != {expected_ext}')
    valid_pcs = {op.address for op in ops}
    for op in ops:
        if op.mnemonic.startswith(('b', 'cb')) and op.mnemonic not in ('bl', 'b.w', 'bx', 'bic.w'):
            if '#0x' in op.op_str:
                dst = int(op.op_str.split('#')[-1], 0)
                r2.require(dst in valid_pcs, f'out-of-block branch at {op.address:#x} -> {dst:#x}')


def assemble_e1(base: bytes | None = None):
    if base is None:
        base = r2.BASE_FILE.read_bytes()
    l1_img, route2_img, sections, l1_all_spans, l1_only_spans = l1.assemble_l1(base)
    r2.require(r2.sha(l1_img) == L1_SHA, 'unexpected Route 2 + L1 digest')
    stock = r2.STOCK_FILE.read_bytes()
    r2.require(r2.sha(stock) == r2.STOCK_SHA and len(stock) == r2.SIZE, 'wrong stock CP')

    r2.require(r2.at(l1_img, SITE_END, 4).hex() == SITE_END_ORIGINAL, f'unexpected bytes at {SITE_END:#x}')
    r2.require(r2.at(stock, SITE_END, 4).hex() == SITE_END_ORIGINAL, f'stock mismatch at {SITE_END:#x}')

    bl_code = r2.asm(f'bl {E_END_WRAP:#x}', SITE_END)
    _check_thumb(bl_code, SITE_END, [E_END_WRAP])
    r2.require(len(bl_code) == 4, 'BL redirect must be 4 bytes')

    guard_code = r2.asm(E_SHARED_GUARD_ASM, E_GUARD)
    _check_thumb(guard_code, E_GUARD, [l1.L1_GUARD])

    wrap_code = r2.asm(E_END_WRAP_ASM, E_END_WRAP)
    _check_thumb(wrap_code, E_END_WRAP, [E_GUARD, SLOW_END, ORIG_FAST_END])

    image = bytearray(l1_img)
    e1_spans = []
    all_spans = list(l1_all_spans)

    def emit(addr: int, code: bytes, name: str) -> None:
        end = addr + len(code)
        r2.require(code and addr % 2 == 0 and end % 2 == 0, f'invalid Thumb span {name}')
        r2.require(all(end <= lo or addr >= hi for lo, hi, _ in all_spans), f'overlap {name}')
        if addr < 0x128000:
            r2.require(0x0011964A <= addr < end <= r2.PAGE + 4096, f'outside free RX tail {name}')
            r2.require(r2.at(l1_img, addr, len(code)) == bytes(len(code)), f'non-zero RX slot {name}')
            r2.require(r2.at(stock, addr, len(code)) == bytes(len(code)), f'non-zero stock RX slot {name}')
        else:
            r2.require(addr == SITE_END and len(code) == 4, f'unexpected high patch {addr:#x}')
        all_spans.append((addr, end, name))
        e1_spans.append((addr, end, name))
        image[addr - r2.BASE:end - r2.BASE] = code

    emit(E_GUARD, guard_code, 'e1_shared_guard')
    emit(E_END_WRAP, wrap_code, 'e1_end_wrapper')
    emit(SITE_END, bl_code, 'e1_bb1f7c_redirect')

    result = bytes(image)
    r2.require(len(result) == r2.SIZE, 'wrong image size')
    r2.require(result[r2.ID_POS:r2.ID_POS + 16].hex() == r2.PAIR_ID, 'compatibility ID changed')
    r2.require(r2.sha(result) == E1_SHA, f'unexpected assembled E1 SHA: {r2.sha(result)}')

    changed_l1 = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                       if l1_img[i:i + 4096] != result[i:i + 4096])
    r2.require(changed_l1 == SECTORS_VS_L1, f'unexpected sectors vs L1: {[hex(s) for s in changed_l1]}')

    changed_r2 = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                       if route2_img[i:i + 4096] != result[i:i + 4096])
    r2.require(changed_r2 == SECTORS_VS_ROUTE2, f'unexpected sectors vs Route 2: {[hex(s) for s in changed_r2]}')

    changed_base = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                         if base[i:i + 4096] != result[i:i + 4096])
    r2.require(changed_base == SECTORS_VS_90632C7, f'unexpected sectors vs 90632c7: {[hex(s) for s in changed_base]}')

    return result, l1_img, route2_img, sections, all_spans, e1_spans


def build(output, *, acknowledge_experimental=False):
    r2.require(acknowledge_experimental, 'pass --acknowledge-experimental')
    output = Path(output).resolve()
    allowed = OUT_ROOT.resolve()
    r2.require(allowed.parent == (ROOT / 'output').resolve() and allowed.name == OUT_ROOT.name and
               output.parent == allowed, 'choose a new directory directly under output/lens-afc-route2-e1')
    if output.exists():
        raise FileExistsError(output)

    base = r2.BASE_FILE.read_bytes()
    image, l1_img, route2_img, sections, all_spans, e1_spans = assemble_e1(base)
    raw = r2.swap16(image)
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

    sectors_vs_l1 = collect_rollback('rollback-l1', raw_l1, SECTORS_VS_L1)
    sectors_vs_r2 = collect_rollback('rollback-route2', raw_r2, SECTORS_VS_ROUTE2)
    sectors_vs_base = collect_rollback('rollback-90632c7', raw_base, SECTORS_VS_90632C7)

    rx_tail = max(hi for lo, hi, _ in all_spans if lo < 0x128000)
    meta = dict(
        profile='route2-l1-e1-90632c7',
        target='ILCE-9M3 4.00',
        experimental=True,
        hardware_ready=False,
        afc_120fps_measured=False,
        camera_writes=0,
        base_sha256=r2.BASE_SHA,
        route2_sha256=r2.OVERLAY_SHA,
        l1_sha256=L1_SHA,
        stock_sha256=r2.STOCK_SHA,
        linked_elf_sha256=r2.ELF_SHA,
        appfw_sha256=r2.AP_SHA,
        pilot_sha256=r2.LIB_SHA,
        sections=sections,
        embedded_pair_build_id=r2.PAIR_ID,
        base_normalized_sha256=r2.normalized(base),
        l1_normalized_sha256=r2.normalized(l1_img),
        overlay_normalized_sha256=r2.normalized(image),
        overlay_sha256=r2.sha(image),
        identity='Preserved 90632c7 pair ID. Identify the overlay by full SHA-256 only.',
        e1_guard=(
            'l1_guard(0x1198d0)==1, context[9D4]==Sync[1E18], context[BCC]==4, '
            'fp[C1]==0, M==1, Z==0, BL[19]==1, (H[4A]==0 or BL[3E]==1)'
        ),
        e1_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in e1_spans
        ],
        all_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in all_spans
        ],
        rx_page_tail=hex(rx_tail),
        rx_page_blank_tail_bytes=r2.PAGE + 4096 - rx_tail,
        e1_site=dict(va=hex(SITE_END), entry=hex(E_END_WRAP), guard=hex(E_GUARD),
                     original=SITE_END_ORIGINAL, redirect=r2.at(image, SITE_END, 4).hex(),
                     slow_target=hex(SLOW_END), slow_callback=hex(SLOW_END_CB),
                     fast_target=hex(ORIG_FAST_END)),
        ospi=dict(payload_only=True, offset=hex(r2.OSPI), byte_order='bswap16', sector_size=4096),
        sectors_vs_l1=sectors_vs_l1,
        changed_bytes_vs_l1=sum(x['changed_bytes'] for x in sectors_vs_l1),
        sectors_vs_route2=sectors_vs_r2,
        changed_bytes_vs_route2=sum(x['changed_bytes'] for x in sectors_vs_r2),
        sectors_vs_90632c7=sectors_vs_base,
        changed_bytes_vs_90632c7=sum(x['changed_bytes'] for x in sectors_vs_base),
        files={k: dict(size=len(v), sha256=r2.sha(v)) for k, v in files.items()},
    )

    allowed.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=allowed, prefix='.route2-e1-') as tmp:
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
    ap = argparse.ArgumentParser(description='Build ILCE-9M3 4.00 Route 2 + L1 + E1 candidate (offline only)')
    ap.add_argument('--output', type=Path, default=DEFAULT)
    ap.add_argument('--acknowledge-experimental', action='store_true')
    args = ap.parse_args(argv)
    meta = build(args.output, acknowledge_experimental=args.acknowledge_experimental)
    print(json.dumps({
        'output': str(args.output),
        'overlay_sha256': meta['overlay_sha256'],
        'changed_bytes_vs_l1': meta['changed_bytes_vs_l1'],
        'sectors_vs_l1': [s['ospi'] for s in meta['sectors_vs_l1']],
        'rx_page_blank_tail_bytes': meta['rx_page_blank_tail_bytes'],
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
