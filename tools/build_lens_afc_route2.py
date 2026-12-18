#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 Route 2 experiment on the exact 90632c7 pair.

No device I/O. Preserve the embedded compatibility ID and report the overlay's
separate normalized digest. Never use a matching embedded ID as flash identity.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from elftools.elf.elffile import ELFFile
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB

ROOT = Path(__file__).resolve().parents[1]
PAIR = ROOT / 'output/research/photo-look-components/90632c7'
BASE_FILE = PAIR / 'cp/cpapp-b.bin'
STOCK_FILE = ROOT.parent / 'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin'
OUT_ROOT = ROOT / 'output/lens-afc-route2'
DEFAULT = OUT_ROOT / '90632c7'
BASE = 0x108000
SIZE = 20872312
OSPI = 0x200000
PAGE = 0x119000
ID_POS = 0x1188c8 - BASE
PAIR_ID = '8317b7e9b1f955c9433fc9f7f2d39459'
BASE_SHA = 'f4951fcbbf16e179d5a8f1b5ba1865ef9ea42c597b468593adc4c8cbb045dff7'
STOCK_SHA = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
OVERLAY_SHA = '8c9c0de7783ccbcfe8abd483cb88542f20dbf1667178b9d62a1dae3b7ea13d8c'
ELF_SHA = '5e9864bb156f902e7d4af71116cc7a12c30683ea38b0d7f081831ae7ad0e81f9'
AP_SHA = '9efd222e49c35f5813128180fd341527a0cf86e03f6afb5373a3ef3fe3fe45a2'
LIB_SHA = 'f53e9b153bd7a0b460ae395efd9ece214c93118cd2e74f3e24b3ce46459918bf'
LIF = 0x020fceb0  # 4.00 LensDataCache, verified in all three captures
SEQ = 0x01a12130  # A8E472, IMX810 singleton
VT = 0x1086a20
# Nominal request and internal VD period are independent. Rows = VD bands,
# columns = requested cadence. Round 20 fps on a 30 Hz grid up to two VDs.
NOMINAL = (8, 16, 33, 50)
BANDS = ((2048, 2176, (1, 2, 4, 6)), (4096, 4352, (1, 1, 2, 3)),
         (8448, 8704, (1, 1, 1, 2)), (12672, 12928, (1, 1, 1, 1)))
# VA, trampoline VA, displaced bytes, name. No edits to protocol functions.
SITES = (
    (0xa27bc2, PAGE + 0x100, '07f169fe', 'lc'),
    (0xb2fcbe, PAGE + 0x200, '4af24061', 'cadence'),
    (0xaa4058, PAGE + 0x300, '40f6d600c0f20200', 'deadline'),
    (0xa8e2ba, PAGE + 0x500, '48f2a061c0f20101', 'imx810'),
)
SECTORS = (0x211000, 0xb1f000, 0xb86000, 0xb9c000, 0xc27000)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def normalized(data):
    return sha(data[:ID_POS] + bytes(16) + data[ID_POS + 16:])


def swap16(data):
    require(len(data) % 2 == 0, 'unaligned OSPI image')
    raw = bytearray(len(data))
    raw[::2], raw[1::2] = data[1::2], data[::2]
    return bytes(raw)


def at(data, va, length):
    return data[va - BASE:va - BASE + length]


def validate_pair(base):
    require(len(base) == SIZE and sha(base) == BASE_SHA, 'wrong 90632c7 CP')
    require(base[ID_POS:ID_POS+16].hex() == PAIR_ID == normalized(base)[:32], 'base BUILD_ID')
    require(base.count(bytes.fromhex(PAIR_ID)) == 1, 'ambiguous BUILD_ID')
    raw = (PAIR / 'replay-symbols/a9clut_cp.elf').read_bytes()
    require(sha(raw) == ELF_SHA, 'wrong linked CP ELF')
    elf = ELFFile(io.BytesIO(raw))
    sym = elf.get_section_by_name('.symtab').get_symbol_by_name('a9clut_cp_build_id')
    require(len(sym) == 1 and sym[0]['st_value'] == ID_POS + BASE, 'ELF ID mismatch')
    sections = {}
    for sec in elf.iter_sections():
        if not sec['sh_flags'] & 2 or not sec['sh_size']:
            continue
        start, size = sec['sh_addr'], sec['sh_size']
        require(start + size <= PAGE or start >= PAGE + 4096, f'RX overlaps {sec.name}')
        require(at(base, start, size) == sec.data(), f'linked section differs: {sec.name}')
        sections[sec.name] = [hex(start), hex(start + size)]
    require(sections.get('.text') == ['0x112000', '0x1188dc'] and
            sections.get('.pilot_status') == ['0x111fc0', '0x111fd0'], 'unexpected CP layout')
    require(PAGE % 4096 == 0 and 0x112000 <= PAGE < 0x128000 and
            at(base, PAGE, 4096) == bytes(4096), 'reserved page is occupied')
    require(sha((PAIR/'lib/appFw.so').read_bytes()) == AP_SHA, 'wrong AP pair')
    require(sha((PAIR/'lib/libpilot_a9m3.so').read_bytes()) == LIB_SHA, 'wrong Pilot library')
    return sections


def asm(text, address):
    return bytes(Ks(KS_ARCH_ARM, KS_MODE_THUMB).asm(text, address)[0])


def jump(src, dst):
    code = asm(f'b.w {dst:#x}', src)
    op, = Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(code, src)
    require(len(code) == 4 and op.mnemonic == 'b.w' and int(op.op_str[1:], 0) == dst,
            f'bad branch {src:#x} -> {dst:#x}')
    return code


def load(reg, value):
    return f'movw {reg}, #{value & 65535}\nmovt {reg}, #{value >> 16}\n'


# Private leaf. Caller saves r0-r3, IP, LR and keeps incoming APSR in IP.
# Check the authoritative flag AND model, never follow an arbitrary CP pointer.
GUARD = f'''
    {load('r0', 0x1bd1328)}
    ldrb r1, [r0]
    cmp r1, #1
    bne reject
    {load('r0', 0x13b7760)}
    ldr r1, [r0]
    cmp r1, #1
    bne reject
    {load('r0', 0x1aaf30c)}
    ldr r1, [r0]
    cmp r1, #5
    bne reject
    ldr r1, [r0, #16]
    cmp r1, #4
    bne reject
    ldr r2, [r0, #0x21c]
    {load('r3', LIF)}
    cmp r2, r3
    bne reject
    ldrb r1, [r2]
    cmp r1, #1
    bne reject
    ldrb r1, [r2, #0x21]
    cmp r1, #7
    bne reject
    ldrb r1, [r2, #0x22]
    and r1, r1, #3
    cmp r1, #1
    bne reject
    ldrb r1, [r2, #0x2b]
    ldrb r3, [r2, #0x2c]
    cmp r3, #0xc0
    blo reject
    orr r1, r1, r3, lsl #8
    ubfx r3, r1, #0, #12
    movw r1, #4095
    cmp r3, r1
    beq reject
    ldr r1, [r0, #0x21c]
    cmp r1, r2
    bne reject
    {load('r0', 0x14ba640)}
    ldrb r1, [r0, #0x17]
    ldrb r2, [r0, #0x18]
    orrs r1, r2
    bne reject
    movs r0, #1
    bx lr
reject:
    movs r0, #0
    bx lr
'''
RESTORE = 'msr apsr_nzcvq, r12\npop.w {r0-r3,r12,lr}\n'


def deadline_guard(ret):
    # Both original functions saved r4-r7,LR then FP. r7 = caller SP - 8.
    # Caller A900DA saves args at [SP+16], keeps context in r5, and has
    # already read context+A2C. Require the exact A8F920/503860 stack layout.
    checks = f'''
        add.w r0, sp, #40
        cmp r7, r0
        bne native
        ldr r0, [r7, #4]
        {load('r1', ret)}
        cmp r0, r1
        bne native
        {load('r0', SEQ + 4)}
        cmp r6, r0
        bne native
        add.w r0, r0, #24
        cmp r5, r0
        bne native
        ldr r0, [r6, #-4]
        {load('r1', VT)}
        cmp r0, r1
        bne native
        ldr r0, [r7, #0x18]
        sub.w r1, r0, r7
        movw r2, #0x7e4
        cmp r1, r2
        bne native
        ldr r0, [r0, #0x10]
        ldr r1, [r7, #-8]
        ldr r2, [r1, #0xa2c]
        movw r3, #2000
        mul r3, r2, r3
        lsr.w r3, r3, #8
        cmp r3, r4
        bne native
    '''
    for low, high, multiples in BANDS:
        checks += f'''
        movw r3, #{low}
        sub.w r1, r2, r3
        cmp.w r1, #{high-low}
        bhi next{low}
        '''
        for nominal, multiple in zip(NOMINAL, multiples, strict=True):
            checks += f'movs r3, #{multiple}\ncmp r0, #{nominal}\nbeq selected\n'
        checks += f'b native\nnext{low}:\n'
    return checks + 'b native\n'


def trampoline(site, entry, displaced, name):
    prefix = f'''
        push.w {{r0-r3,r12,lr}}
        mrs r12, apsr
        bl {PAGE:#x}
        cmp r0, #1
        bne native
    '''
    resume = site + len(bytes.fromhex(displaced))
    if name == 'lc':
        # Original BL B2F898 after both mode exceptions. Restore its exact LR.
        selected = 'mov.w r0, #0\npop {r7,pc}\n'
        native = load('lr', resume | 1)
        resume = 0xb2f898
    elif name == 'cadence':
        # Keep the final configuration override in B2FC7C.
        selected = 'mov.w r0, #1\nmovw r1, #0xa640\nb finish\n'
        native = 'movw r1, #0xa640\n'
    else:
        first = name == 'deadline'
        prefix += deadline_guard(0xa90233 if first else 0xa90271)
        dst = 'r0' if first else 'r1'
        original = 133334 if first else 100000
        # Only replace the saved destination. Keep the original accumulator,
        # rounding code and the tighter of the old and new targets.
        prefix += 'selected:\nmul r3, r4, r3\n' + load('r2', original)
        prefix += f'cmp r3, r2\nbhs native\nstr r3, [sp, #{0 if first else 4}]\n'
        selected = 'b finish\n'
        native = load(dst, original)
    body = asm(prefix + RESTORE + selected + 'native:\n' + RESTORE + native + 'finish:\n', entry)
    ops = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(body, entry))
    require(sum(op.size for op in ops) == len(body) and
            [int(op.op_str[1:], 0) for op in ops if op.mnemonic == 'bl'] == [PAGE], 'bad guard call')
    return body + jump(entry + len(body), resume)


def assemble(base):
    sections = validate_pair(base)
    stock = STOCK_FILE.read_bytes()
    require(sha(stock) == STOCK_SHA and len(stock) == SIZE, 'wrong stock CP')
    image = bytearray(base)
    spans = []

    def emit(addr, code, name):
        end = addr + len(code)
        require(code and addr % 2 == 0 and end % 2 == 0, 'invalid Thumb span')
        require(all(end <= lo or addr >= hi for lo, hi, _ in spans), 'patch overlap')
        require(at(stock, addr, len(code)) == at(base, addr, len(code)), 'overlaps existing modification')
        if addr < 0x128000:
            require(PAGE <= addr < end <= PAGE+4096, 'outside free RX page')
        else:
            require(any(addr == site and len(code) == 4 for site, *_ in SITES), 'unexpected redirect')
        spans.append((addr, end, name))
        image[addr-BASE:end-BASE] = code

    emit(PAGE, asm(GUARD, PAGE), 'guard')
    for spec in SITES:
        site, entry, displaced, name = spec
        require(at(base, site, len(displaced)//2).hex() == displaced, f'wrong instruction at {site:#x}')
        emit(entry, trampoline(*spec), name)
        emit(site, jump(site, entry), name + '_redirect')
    result = bytes(image)
    require(len(result) == SIZE and result[ID_POS:ID_POS+16].hex() == PAIR_ID, 'compatibility ID changed')
    require(sha(result) == OVERLAY_SHA, 'unexpected assembled Route 2 bytes')
    changed = [i for i in range(0, SIZE, 4096) if base[i:i+4096] != result[i:i+4096]]
    require(tuple(OSPI+i for i in changed) == SECTORS, 'unexpected OSPI sectors')
    return result, sections, spans


def build(output, *, acknowledge_experimental=False):
    require(acknowledge_experimental, 'pass --acknowledge-experimental')
    output = Path(output).resolve()
    allowed = OUT_ROOT.resolve()
    require(allowed.parent == (ROOT/'output').resolve() and allowed.name == OUT_ROOT.name and
            output.parent == allowed, 'choose a new directory directly under output/lens-afc-route2')
    if output.exists():
        raise FileExistsError(output)
    base = BASE_FILE.read_bytes()
    image, sections, spans = assemble(base)
    raw, old = swap16(image), swap16(base)
    require(swap16(raw) == image and OSPI + len(raw) <= 0x4000000, 'OSPI round trip')
    files = {'cpapp-b.bin': image, 'cpapp-b.ospi-bswap16.bin': raw}
    sectors = []
    check = bytearray(raw)
    for sector in SECTORS:
        pos = sector - OSPI
        prev, cur = old[pos:pos+4096], raw[pos:pos+4096]
        require(len(prev) == 4096 and prev != cur, 'sector verification')
        files[f'rollback-90632c7/nor_{sector:08x}.bin'] = prev
        check[pos:pos+4096] = prev
        sectors.append(dict(ospi=hex(sector), logical_offset=hex(pos), before=sha(prev), after=sha(cur),
                            changed_bytes=sum(x != y for x, y in zip(prev, cur))))
    require(check == old, 'incomplete rollback')
    meta = dict(profile='route2-90632c7', target='ILCE-9M3 4.00', experimental=True,
                hardware_ready=False, afc_120fps_measured=False, camera_writes=0,
                base_sha256=BASE_SHA, stock_sha256=STOCK_SHA, linked_elf_sha256=ELF_SHA,
                appfw_sha256=AP_SHA, pilot_sha256=LIB_SHA, sections=sections,
                embedded_pair_build_id=PAIR_ID, base_normalized_sha256=normalized(base),
                overlay_normalized_sha256=normalized(image),
                identity='Preserved 90632c7 pair ID. Identify the overlay by full SHA-256 only.',
                guard='present=1 category=4 state=5 classifier=1 native E, validated LIF, ID >= C000, low12 != FFF, automatic config',
                deadline_nominal_ms=NOMINAL, deadline_q8_min_max_multipliers=BANDS, deadline_tick_us=0.5,
                ranges=[dict(va=hex(lo), end_exclusive=hex(hi), purpose=name,
                             sha256=sha(at(image, lo, hi-lo))) for lo, hi, name in spans],
                sites=[dict(va=hex(s), entry=hex(e), original=o, redirect=at(image,s,4).hex(), name=n)
                       for s,e,o,n in SITES],
                ospi=dict(payload_only=True, offset=hex(OSPI), byte_order='bswap16', sector_size=4096),
                rollback='Reference sectors only. Valid from this exact overlay to 90632c7, not a camera backup.',
                sectors_vs_90632c7=sectors, changed_bytes=sum(x['changed_bytes'] for x in sectors),
                files={k:dict(size=len(v), sha256=sha(v)) for k,v in files.items()})
    allowed.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=allowed, prefix='.route2-') as tmp:
        stage = Path(tmp)/'verified'
        for name, data in files.items():
            path = stage/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            require(path.read_bytes() == data, f'failed readback: {name}')
        (stage/'manifest.json').write_text(json.dumps(meta, indent=2)+'\n', encoding='utf-8')
        stage.rename(output)
    return meta


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=DEFAULT)
    parser.add_argument('--acknowledge-experimental', action='store_true', required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.output, acknowledge_experimental=args.acknowledge_experimental), indent=2))
