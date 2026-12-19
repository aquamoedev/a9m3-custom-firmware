#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 Route 2 + L1 (Mode-1 preservation) builder on 90632c7.

No device I/O. Extends the exact verified Route 2 overlay (8c9c0de7...) with a
strictly third-party-guarded wrapper at 0x004FAA5A (BL 0x001197A0 -> 0x001198D0)
so declared-cmd-0x34 third-party lenses (0xC583, 0xC932) stay in Mode 1 at
60/120 fps while genuine Sony lenses remain bit-for-bit on native Mode 2.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

import build_lens_afc_route2 as r2

ROOT = r2.ROOT
OUT_ROOT = ROOT / 'output/lens-afc-route2-l1'
DEFAULT = OUT_ROOT / '90632c7-l1'

SITE = 0x004FAA5A
SITE_ORIGINAL = 'e0f18af7'  # bl #0xadb972
L1_ENTRY = 0x001197A0
L1_GUARD = 0x001198D0
MODE_ADDR = 0x01AA5184
BL_ADDR = 0x017B0B28
SYNC_ADDR = 0x017C9D00
ALLOWED_IDS = (0xC583, 0xC932)

SECTORS_VS_ROUTE2 = (0x211000, 0x5F2000)
SECTORS_VS_90632C7 = tuple(sorted(set(r2.SECTORS) | set(SECTORS_VS_ROUTE2)))

IDENTITY_ASM = f'''
    push {{r4,lr}}
    bl {r2.PAGE:#x}
    cmp r0,#1
    bne reject
    {r2.load('r0', r2.LIF)}
    ldrb r2,[r0,#0x2b]
    ldrb r1,[r0,#0x2c]
    orr r2,r2,r1,lsl #8
    movw r3,#0xc583
    cmp r2,r3
    beq allowed_id
    movw r3,#0xc932
    cmp r2,r3
    bne reject
allowed_id:
    {r2.load('r0', BL_ADDR)}
    ldrb r1,[r0,#0x34]
    cmp r1,#1
    bne reject
    ldrb r1,[r0,#0x43]
    ldrb r2,[r0,#0x4a]
    orrs r1,r2
    ldrb r2,[r0,#0x6b]
    orrs r1,r2
    bne reject
    {r2.load('r0', SYNC_ADDR)}
    ldr r1,[r0,#0x7d4]
    cmp r1,#3
    bne reject
    {r2.load('r0', SYNC_ADDR + 0x1e18)}
    ldr r1,[r0]
    cmp r1,#8
    beq accept
    cmp r1,#16
    bne reject
accept:
    movs r0,#1
    pop {{r4,pc}}
reject:
    movs r0,#0
    pop {{r4,pc}}
'''

WRAPPER_ASM = f'''
    push.w {{r0,r1,r2,r3,r12,lr}}
    mrs r12, apsr
    push.w {{r4,r12}}
    cmp r0,#2
    bne done
    ldr.w r1,[r9,#0xbec]
    cmp r1,#4
    bne done
    ldrb.w r1,[r11,#0xc1]
    cmp r1,#0
    bne done
    {r2.load('r1', MODE_ADDR)}
    ldr r2,[r1]
    cmp r2,#0
    bne done
    bl {L1_GUARD:#x}
    cmp r0,#1
    bne done
    ldr.w r2,[r9,#0x9f4]
    cmp r1,r2
    bne done
    str r0,[sp,#8]
done:
    pop.w {{r4,r12}}
    msr APSR_nzcvqg,r12
    pop.w {{r0,r1,r2,r3,r12,lr}}
    b.w 0xadb972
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


def assemble_l1(base: bytes | None = None):
    if base is None:
        base = r2.BASE_FILE.read_bytes()
    route2_img, sections, r2_spans = r2.assemble(base)
    stock = r2.STOCK_FILE.read_bytes()
    r2.require(r2.sha(stock) == r2.STOCK_SHA and len(stock) == r2.SIZE, 'wrong stock CP')

    r2_rx_end = max(hi for lo, hi, _ in r2_spans if lo < 0x128000)
    r2.require(r2_rx_end == 0x0011964A, f'unexpected Route 2 RX tail {r2_rx_end:#x}')
    r2.require(r2.at(route2_img, r2_rx_end, r2.PAGE + 4096 - r2_rx_end) == bytes(r2.PAGE + 4096 - r2_rx_end),
               'Route 2 RX tail is not zero')
    r2.require(r2.at(route2_img, SITE, 4).hex() == SITE_ORIGINAL, f'unexpected bytes at {SITE:#x}')
    r2.require(r2.at(stock, SITE, 4).hex() == SITE_ORIGINAL, f'stock mismatch at {SITE:#x}')

    bl_code = r2.asm(f'bl {L1_ENTRY:#x}', SITE)
    _check_thumb(bl_code, SITE, [L1_ENTRY])
    r2.require(len(bl_code) == 4, 'BL redirect must be 4 bytes')

    wrap_code = r2.asm(WRAPPER_ASM, L1_ENTRY)
    _check_thumb(wrap_code, L1_ENTRY, [L1_GUARD, 0x00ADB972])

    guard_code = r2.asm(IDENTITY_ASM, L1_GUARD)
    _check_thumb(guard_code, L1_GUARD, [r2.PAGE])

    image = bytearray(route2_img)
    l1_spans = []
    all_spans = list(r2_spans)

    def emit(addr: int, code: bytes, name: str) -> None:
        end = addr + len(code)
        r2.require(code and addr % 2 == 0 and end % 2 == 0, f'invalid Thumb span {name}')
        r2.require(all(end <= lo or addr >= hi for lo, hi, _ in all_spans), f'overlap {name}')
        if addr < 0x128000:
            r2.require(r2_rx_end <= addr < end <= r2.PAGE + 4096, f'outside free RX tail {name}')
            r2.require(r2.at(route2_img, addr, len(code)) == bytes(len(code)), f'non-zero RX slot {name}')
            r2.require(r2.at(stock, addr, len(code)) == bytes(len(code)), f'non-zero stock RX slot {name}')
        else:
            r2.require(addr == SITE and len(code) == 4, f'unexpected high patch {addr:#x}')
        all_spans.append((addr, end, name))
        l1_spans.append((addr, end, name))
        image[addr - r2.BASE:end - r2.BASE] = code

    emit(L1_ENTRY, wrap_code, 'l1_wrapper')
    emit(L1_GUARD, guard_code, 'l1_guard')
    emit(SITE, bl_code, 'l1_mode_redirect')

    result = bytes(image)
    r2.require(len(result) == r2.SIZE, 'wrong image size')
    r2.require(result[r2.ID_POS:r2.ID_POS + 16].hex() == r2.PAIR_ID, 'compatibility ID changed')

    changed_r2 = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                       if route2_img[i:i + 4096] != result[i:i + 4096])
    r2.require(changed_r2 == SECTORS_VS_ROUTE2, f'unexpected sectors vs Route 2: {[hex(s) for s in changed_r2]}')

    changed_base = tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                         if base[i:i + 4096] != result[i:i + 4096])
    r2.require(changed_base == SECTORS_VS_90632C7, f'unexpected sectors vs 90632c7: {[hex(s) for s in changed_base]}')

    return result, route2_img, sections, all_spans, l1_spans


def build(output, *, acknowledge_experimental=False):
    r2.require(acknowledge_experimental, 'pass --acknowledge-experimental')
    output = Path(output).resolve()
    allowed = OUT_ROOT.resolve()
    r2.require(allowed.parent == (ROOT / 'output').resolve() and allowed.name == OUT_ROOT.name and
               output.parent == allowed, 'choose a new directory directly under output/lens-afc-route2-l1')
    if output.exists():
        raise FileExistsError(output)

    base = r2.BASE_FILE.read_bytes()
    image, route2_img, sections, all_spans, l1_spans = assemble_l1(base)
    raw = r2.swap16(image)
    raw_r2 = r2.swap16(route2_img)
    raw_base = r2.swap16(base)
    r2.require(r2.swap16(raw) == image and r2.OSPI + len(raw) <= 0x4000000, 'OSPI round trip')

    files = {
        'cpapp-b.bin': image,
        'cpapp-b.ospi-bswap16.bin': raw,
    }

    sectors_vs_r2 = []
    check_r2 = bytearray(raw)
    for sector in SECTORS_VS_ROUTE2:
        pos = sector - r2.OSPI
        prev, cur = raw_r2[pos:pos + 4096], raw[pos:pos + 4096]
        r2.require(len(prev) == 4096 and prev != cur, 'sector verification vs Route 2')
        files[f'rollback-route2/nor_{sector:08x}.bin'] = prev
        check_r2[pos:pos + 4096] = prev
        sectors_vs_r2.append(dict(
            ospi=hex(sector), logical_offset=hex(pos),
            before=r2.sha(prev), after=r2.sha(cur),
            changed_bytes=sum(x != y for x, y in zip(prev, cur)),
        ))
    r2.require(bytes(check_r2) == raw_r2, 'incomplete rollback to Route 2')

    sectors_vs_base = []
    check_base = bytearray(raw)
    for sector in SECTORS_VS_90632C7:
        pos = sector - r2.OSPI
        prev, cur = raw_base[pos:pos + 4096], raw[pos:pos + 4096]
        r2.require(len(prev) == 4096 and prev != cur, 'sector verification vs 90632c7')
        files[f'rollback-90632c7/nor_{sector:08x}.bin'] = prev
        check_base[pos:pos + 4096] = prev
        sectors_vs_base.append(dict(
            ospi=hex(sector), logical_offset=hex(pos),
            before=r2.sha(prev), after=r2.sha(cur),
            changed_bytes=sum(x != y for x, y in zip(prev, cur)),
        ))
    r2.require(bytes(check_base) == raw_base, 'incomplete rollback to 90632c7')

    rx_tail = max(hi for lo, hi, _ in all_spans if lo < 0x128000)
    meta = dict(
        profile='route2-l1-90632c7',
        target='ILCE-9M3 4.00',
        experimental=True,
        hardware_ready=False,
        afc_120fps_measured=False,
        camera_writes=0,
        base_sha256=r2.BASE_SHA,
        route2_sha256=r2.OVERLAY_SHA,
        stock_sha256=r2.STOCK_SHA,
        linked_elf_sha256=r2.ELF_SHA,
        appfw_sha256=r2.AP_SHA,
        pilot_sha256=r2.LIB_SHA,
        sections=sections,
        embedded_pair_build_id=r2.PAIR_ID,
        base_normalized_sha256=r2.normalized(base),
        route2_normalized_sha256=r2.normalized(route2_img),
        overlay_normalized_sha256=r2.normalized(image),
        overlay_sha256=r2.sha(image),
        identity='Preserved 90632c7 pair ID. Identify the overlay by full SHA-256 only.',
        l1_guard=(
            'r0==2, parent[BEC]==4, fp[C1]==0, M==0, route2_guard(0x119000)==1, '
            'LIF ID in {0xC583,0xC932}, BL[34]==1, BL[43]==BL[4A]==BL[6B]==0, '
            'Sync[7D4]==3, Sync[1E18] in {8,16}, parent[9F4]==Sync[1E18]'
        ),
        l1_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in l1_spans
        ],
        all_ranges=[
            dict(va=hex(lo), end_exclusive=hex(hi), size=hi - lo, purpose=name,
                 sha256=r2.sha(r2.at(image, lo, hi - lo)))
            for lo, hi, name in all_spans
        ],
        rx_page_tail=hex(rx_tail),
        rx_page_blank_tail_bytes=r2.PAGE + 4096 - rx_tail,
        l1_site=dict(va=hex(SITE), entry=hex(L1_ENTRY), guard=hex(L1_GUARD),
                     original=SITE_ORIGINAL, redirect=r2.at(image, SITE, 4).hex()),
        ospi=dict(payload_only=True, offset=hex(r2.OSPI), byte_order='bswap16', sector_size=4096),
        sectors_vs_route2=sectors_vs_r2,
        changed_bytes_vs_route2=sum(x['changed_bytes'] for x in sectors_vs_r2),
        sectors_vs_90632c7=sectors_vs_base,
        changed_bytes_vs_90632c7=sum(x['changed_bytes'] for x in sectors_vs_base),
        files={k: dict(size=len(v), sha256=r2.sha(v)) for k, v in files.items()},
    )

    allowed.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=allowed, prefix='.route2-l1-') as tmp:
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
    ap = argparse.ArgumentParser(description='Build ILCE-9M3 4.00 Route 2 + L1 candidate (offline only)')
    ap.add_argument('--output', type=Path, default=DEFAULT)
    ap.add_argument('--acknowledge-experimental', action='store_true')
    args = ap.parse_args(argv)
    meta = build(args.output, acknowledge_experimental=args.acknowledge_experimental)
    print(json.dumps({
        'output': str(args.output),
        'overlay_sha256': meta['overlay_sha256'],
        'changed_bytes_vs_route2': meta['changed_bytes_vs_route2'],
        'sectors_vs_route2': [s['ospi'] for s in meta['sectors_vs_route2']],
        'rx_page_blank_tail_bytes': meta['rx_page_blank_tail_bytes'],
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
