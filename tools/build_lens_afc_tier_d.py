#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 Custom-LUT Tier D experiment. No device I/O.

Recreate the exact Tier A reference, then replace two deadline targets for
selected lens IDs at a near-120 Hz input period. No change to lens commands,
response handlers, timeouts, or the release-wait algorithm. A short deadline
does not establish optical tracking, physical throughput, or motor safety.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB

import build_lens_burst_test_packages as ref

TIER_A_SHA = '771ca9bf7e2b9e98a55806c380f2e415423004946cd4b203be24425ee5d9406c'
TIER_D_SHA = '03a5638321437c060281fbb3802c6c4c372deeb8c2d04500fdb42ca0157ff6a8'
PROFILE = 'tier-d-custom-lut-afc120-c932-c583'
PAGE = 0x119000  # empty RX page in the pinned a0eb855 layout, outside the build ID
SITES = (
    (0xAA4058, PAGE, 0, 133334, '40f6d600c0f20200'),
    (0xA8E2BA, PAGE + 0x100, 1, 100000, '48f2a061c0f20101'),
)


def tier_a() -> bytes:
    base = ref.CUSTOM_LUT_CP.read_bytes()
    ref.validate_custom_lut(base)
    image = ref.apply_patches(base, ref.TIERS[ref.TIER_A]['patches'])
    if ref.sha256(image) != TIER_A_SHA:
        raise ValueError('Tier A identity mismatch')
    return image


def branch(src: int, dst: int) -> bytes:
    code = bytes(Ks(KS_ARCH_ARM, KS_MODE_THUMB).asm(f'b.w {dst:#x}', src)[0])
    op = next(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(code, src))
    if len(code) != 4 or op.mnemonic != 'b.w' or int(op.op_str[1:], 0) != dst:
        raise ValueError(f'Thumb branch did not round-trip at {src:#x}')
    return code


def selector(site: int, entry: int, reg: int, original: int) -> bytes:
    # Both original MOVW/MOVT pairs are followed by an unconditional CMP
    # (after LDR at the first site), so no flags are live. Preserve r2/r3,
    # all other GPRs except the original destination, and the original LR.
    # r5 = &sequence.deadline, r6 = &sequence.delta, r4 = period in 0.5 us.
    # Match the lens ID byte order used by stock Mount_GetLensModelID 45872C.
    # Use the caller's period, leaving the original quantizer and longer input
    # deadlines intact. No calls, no firmware-global stores and no literal pool.
    asm = f'''
        push {{r2,r3}}
        sub.w r2,r5,r6
        cmp r2,#0x18
        bne native
        movw r3,#16000
        cmp r4,r3
        blo native
        movw r3,#17000
        cmp r4,r3
        bhi native
        cmp.w r6,#0x100000
        blo native
        cmp.w r6,#0x3e00000
        bhs native
        ldr r2,[r6,#-4]
        movw r3,#0x6a20
        movt r3,#0x108
        cmp r2,r3
        bne native
        movw r2,#0x7760
        movt r2,#0x13b
        ldr r2,[r2]
        cmp r2,#1
        bne native
        movw r2,#0xf31c
        movt r2,#0x1aa
        ldr r3,[r2]
        cmp r3,#4
        bne native
        ldr r2,[r2,#0x20c]
        cmp.w r2,#0x100000
        blo native
        cmp.w r2,#0x3e00000
        bhs native
        ldrb r3,[r2,#0x2b]
        ldrb r2,[r2,#0x2c]
        orr.w r2,r3,r2,lsl #8
        movw r3,#0xc932
        cmp r2,r3
        beq selected
        movw r3,#0xc583
        cmp r2,r3
        bne native
    selected:
        mov r{reg},r4
        b done
    native:
        movw r{reg},#{original & 65535}
        movt r{reg},#{original >> 16}
    done:
        pop {{r2,r3}}
    '''
    code = bytes(Ks(KS_ARCH_ARM, KS_MODE_THUMB).asm(asm, entry)[0])
    code += branch(entry + len(code), site + 8)
    if len(code) > 0x100:
        raise ValueError('Selector exceeds reserved slot')
    return code


def candidate(base: bytes) -> bytes:
    if len(base) != ref.CP_SIZE or ref.sha256(base) != TIER_A_SHA:
        raise ValueError('Requires exact Custom-LUT a0eb855 Tier A')
    page = PAGE - ref.CP_LOAD_BASE
    if base[page:page + 4096] != bytes(4096):
        raise ValueError('Expected empty RX page')
    out = bytearray(base)
    for site, entry, reg, original, expected in SITES:
        start = site - ref.CP_LOAD_BASE
        if base[start:start + 8].hex() != expected:
            raise ValueError(f'Unexpected code at {site:#x}')
        code = selector(site, entry, reg, original)
        off = entry - ref.CP_LOAD_BASE
        out[off:off + len(code)] = code
        out[start:start + 4] = branch(site, entry)
    result = bytes(out)
    if ref.sha256(result) != TIER_D_SHA:
        raise ValueError('Assembled image differs from the tested byte sequence')
    return result


def build(output: Path) -> dict:
    output = output.resolve()
    ref._guard_output_dir(output)
    if output.exists():
        raise FileExistsError(output)
    stock = ref.STOCK_CP.read_bytes()
    ref.validate_stock(stock)
    base = tier_a()
    image = candidate(base)
    delta = ref.diff_summary(base, image, keep_offsets=True)
    if set(delta['nor_sector_offsets']) != {0x211000, 0xB86000, 0xB9C000}:
        raise ValueError('Unexpected sector delta vs Tier A')
    ref.assert_zero_overlap(set(ref.diff_offsets(stock, base)), set(delta['cp_offsets']))
    if ref.build_id_offsets(base) != ref.build_id_offsets(image) or not ref.build_id_offsets(base):
        raise ValueError('BUILD_ID mismatch')
    raw = ref.bswap16(image)
    if ref.bswap16(raw) != image or ref.OSPI_CP_OFFSET + len(raw) > ref.OSPI_SIZE:
        raise ValueError('OSPI layout mismatch')
    files = {'cpapp-b.bin': image, 'cpapp-b.ospi-bswap16.bin': raw}
    meta = {
        'profile': PROFILE, 'target': 'ILCE-9M3 4.00', 'experimental': True,
        'hardware_ready': False, 'afc_120fps_measured': False,
        'base_tier_a_sha256': TIER_A_SHA, 'custom_lut_sha256': ref.EXPECTED_CUSTOM_SHA256,
        'build_id': ref.EXPECTED_BUILD_ID, 'stock_sha256': ref.EXPECTED_STOCK_SHA256,
        'scope': {'lens_ids': ['0xC932', '0xC583'], 'category': 4,
                  'period_ticks_inclusive': [16000, 17000], 'tick_us': 0.5,
                  'condition': 'IMX810 vtable 0x1086a20, pointer spacing 24, mount present, in-range LIF pointer',
                  'target_ticks': 'one input period', 'explicit_af_mode_check': False},
        'gates': [{'site': hex(site), 'selector': hex(entry), 'original_ticks': ticks,
                   'original_bytes': original, 'branch': branch(site, entry).hex()}
                  for site, entry, _, ticks, original in SITES],
        'changed_bytes_vs_tier_a': delta['changed_byte_count'],
        'sectors_vs_tier_a': [hex(v) for v in delta['nor_sector_offsets']],
        'ospi': {'payload_only': True, 'byte_order': 'bswap16', 'cp_raw_offset': '0x200000'},
        'files': {name: {'size': len(content), 'sha256': ref.sha256(content)}
                  for name, content in files.items()},
    }
    output.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        (output / name).write_bytes(data)
    (output / 'manifest.json').write_text(json.dumps(meta, indent=2) + '\n', encoding='utf-8')
    return meta


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ref.ALLOWED_ROOT / PROFILE)
    parser.add_argument('--acknowledge-experimental', action='store_true', required=True)
    print(json.dumps(build(parser.parse_args().output), indent=2))
