#!/usr/bin/env python3
"""M4-1D tracking fix with current-Sync pointer handling.

The af23 image required ``*[0x016BEBA0] == 0x017C9D00``.  The priority
investigation shows that this holder can point at a synchronized clone.  This
variant reads the priority from the current holder and keeps the existing
third-party, cadence, mode and priority guards unchanged.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import build_lens_afc_route2 as r2
import build_lens_afc_route2_m41d_fix as old

ROOT = old.ROOT
OUT_ROOT = ROOT / 'output/lens-afc-route2-m41d-syncptr-fix'
DEFAULT = OUT_ROOT / '90632c7-syncptr-fix'

P3_GUARD_SIZE = len(r2.asm(old.P3_GUARD_ASM, old.P3_GUARD))
M41D_GUARD_SIZE = len(r2.asm(old.M41D_GUARD_ASM, old.FIX_M41D_GUARD))

P3_GUARD_ASM = f'''
    push {{r4,lr}}
    bl {old.l1.L1_GUARD:#x}
    cmp r0,#1
    bne original
    {r2.load('r3', old.SYNC_PTR_ADDR)}
    ldr r4,[r3]
    cmp r4,#0
    beq original
    ldr.w r2,[r4,#{old.SYNC_AFC_PRIO_OFF:#x}]
    cmp r2,#0
    beq done
    cmp r2,#2
    beq done
original:
    movs r0,#0
done:
    pop {{r4,pc}}
'''

M41D_GUARD_ASM = f'''
    push {{r4, lr}}
    bl {old.l1.L1_GUARD:#x}
    cmp r0, #1
    bne reject
    {r2.load('r0', old.l1.BL_ADDR)}
    ldrb.w r1, [r0, #0x1d]
    cmp r1, #1
    bne reject
    {r2.load('r0', old.S0_ADDR)}
    ldr r1, [r0, #0x10]
    cmp r1, #4
    bne reject
    {r2.load('r0', old.B1D_BLK_ADDR)}
    ldrb r1, [r0]
    cmp r1, #0
    bne reject
    {r2.load('r0', old.MODE_ADDR)}
    ldr r1, [r0]
    subs r1, r1, #3
    cmp r1, #1
    bhi reject
    {r2.load('r0', old.SYNC_PTR_ADDR)}
    ldr r4, [r0]
    cmp r4, #0
    beq reject
    ldr.w r3, [r4, #{old.SYNC_AFC_PRIO_OFF:#x}]
    {r2.load('r2', old.SYNC_MAIN_ADDR + 0x1e18)}
    ldr r2, [r2]
    cmp r2, #8
    beq cadence_ok
    cmp r2, #16
    bne reject
cadence_ok:
    cmp r3, #1
    bne reject
    movs r0, #1
    pop {{r4, pc}}
reject:
    movs r0, #0
    pop {{r4, pc}}
'''


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def assemble_syncptr(base: bytes | None = None):
    if base is None:
        base = r2.BASE_FILE.read_bytes()
    image = bytearray(old.assemble_fix(base)[0])
    p3 = r2.asm(P3_GUARD_ASM, old.P3_GUARD)
    m41d = r2.asm(M41D_GUARD_ASM, old.FIX_M41D_GUARD)
    r2.require(len(p3) <= P3_GUARD_SIZE, 'sync-pointer P3 guard grew')
    r2.require(len(m41d) <= M41D_GUARD_SIZE, 'sync-pointer M4-1D guard grew')
    for address, code, size in (
        (old.P3_GUARD, p3, P3_GUARD_SIZE),
        (old.FIX_M41D_GUARD, m41d, M41D_GUARD_SIZE),
    ):
        offset = address - r2.BASE
        image[offset:offset + size] = code + bytes(size - len(code))
    result = bytes(image)
    r2.require(len(result) == r2.SIZE, 'wrong image size')
    r2.require(result[r2.ID_POS:r2.ID_POS + 16].hex() == r2.PAIR_ID,
               'compatibility ID changed')
    return result


def build(output: Path = DEFAULT):
    output = Path(output).resolve()
    if output.exists():
        raise FileExistsError(output)
    base = r2.BASE_FILE.read_bytes()
    image = assemble_syncptr(base)
    c5r = old.assemble_fix(base)[1]
    raw = r2.swap16(image)
    raw_c5r = r2.swap16(c5r)
    rows = []
    files = {
        'cpapp-b.bin': image,
        'cpapp-b.ospi-bswap16.bin': raw,
    }
    check = bytearray(raw)
    for sector in (r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                   if raw_c5r[i:i + 4096] != raw[i:i + 4096]):
        pos = sector - r2.OSPI
        before, after = raw_c5r[pos:pos + 4096], raw[pos:pos + 4096]
        files[f'rollback-c5r/nor_{sector:08x}.bin'] = before
        check[pos:pos + 4096] = before
        rows.append({
            'ospi': hex(sector),
            'logical_offset': hex(pos),
            'before': sha(before),
            'after': sha(after),
            'changed_bytes': sum(a != b for a, b in zip(before, after)),
        })
    r2.require(bytes(check) == raw_c5r, 'incomplete C5R rollback')
    meta = {
        'profile': 'route2-l1-e1-c5r-p3-m41d-syncptr-fix-90632c7',
        'target': 'ILCE-9M3 4.00',
        'experimental': True,
        'hardware_ready': False,
        'camera_writes': 0,
        'overlay_sha256': sha(image),
        'base_sha256': r2.BASE_SHA,
        'c5r_sha256': old.c5r.C5R_SHA,
        'source_fix_sha256': sha(old.assemble_fix(base)[0]),
        'behavior': {
            'priority_0_af': 'current Sync pointer + Mode 1 + real 0x34 path',
            'priority_1_release': 'current Sync pointer + M=4 fast branch',
            'priority_2_balanced': 'current Sync pointer + Mode 1 + real 0x34 path',
            'sync_pointer': 'reads [0x016BEBA0]+0x848 instead of requiring 0x017C9D00',
        },
        'sync_pointer_fix': {
            'holder': hex(old.SYNC_PTR_ADDR),
            'priority_offset': hex(old.SYNC_AFC_PRIO_OFF),
            'old_required_pointer': hex(old.SYNC_MAIN_ADDR),
            'null_pointer': 'rejects safely',
        },
        'sectors_vs_c5r': rows,
        'changed_bytes_vs_c5r': sum(row['changed_bytes'] for row in rows),
        'files': {name: {'size': len(data), 'sha256': sha(data)}
                  for name, data in files.items()},
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent, prefix='.syncptr-fix-') as tmp:
        stage = Path(tmp) / 'verified'
        for name, data in files.items():
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            r2.require(path.read_bytes() == data, f'failed readback {name}')
        (stage / 'manifest.json').write_text(
            json.dumps(meta, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        stage.rename(output)
    return meta


def main(argv=None):
    parser = argparse.ArgumentParser(description='Build current-Sync-pointer M4-1D fix')
    parser.add_argument('--output', type=Path, default=DEFAULT)
    args = parser.parse_args(argv)
    meta = build(args.output)
    print(json.dumps({
        'output': str(args.output),
        'overlay_sha256': meta['overlay_sha256'],
        'sectors_vs_c5r': [row['ospi'] for row in meta['sectors_vs_c5r']],
    }, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
