"""Replay the stock 4.00 CC1 metadata writers and compare v1.00 SR2 observations.

The fixture supplies the two pointer tables and a mode-0 descriptor with zero
adjustments. It stops after each primary field write, before optional outputs.
It does not run the final RAW serializer or any EVF pixel path.
"""

import argparse
import hashlib
import json
import struct
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, Uc
from unicorn import arm_const as arm

from factory_still_color_base import CN2_SHA256, CP_SHA256, CP_VA_BASE, STOCK_CP, TEMPLATE


# name, dispatch entry VA, key, writer PC, stop PC, destination offset
FIELDS = (
    ('base', 0xDF60B8, 0x107842, 0x25A150, 0x25A20A, 0x8BE),
    ('A1',   0xDF60C8, 0x107844, 0x25A4E4, 0x25A574, 0x8DE),
    ('A2',   0xDF60D0, 0x107845, 0x25A680, 0x25A710, 0x8EE),
)
CODE = tuple((start, end) for _, _, _, start, end, _ in FIELDS) + (
    (0x7AB8B4, 0x7ABA1A), (0x7A8ECC, 0x7A8F16), (0x7BB042, 0x7BB12E),
)
STACK, OUT, ARGS = 0x04000800, 0x04100000, 0x04200000
BANK = 0x01830350
OBSERVATIONS = Path(__file__).resolve().parents[1] / 'docs' / 'photo-st-sr2-observations.json'


def checked(path, expected):
    blob = path.read_bytes()
    if hashlib.sha256(blob).hexdigest() != expected:
        raise ValueError(f'{path.name}: stock SHA-256 mismatch')
    return blob


def replay(template: Path = TEMPLATE, *, stock: Path = STOCK_CP) -> tuple[tuple[int, ...], ...]:
    """Return (base, A1, A2) as signed halfwords from the stock primary writes."""
    image = checked(stock, CP_SHA256)
    cn2 = checked(template, CN2_SHA256)
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    pages = set()

    def write(addr, data):
        for page in range(addr & ~0xFFF, addr + len(data), 0x1000):
            if page not in pages:
                vm.mem_map(page, 0x1000)
                pages.add(page)
        vm.mem_write(addr, data)

    for start, end in CODE:
        write(start, image[start - CP_VA_BASE:end - CP_VA_BASE])
    for va, off, size in ((0x0182F150, 0x1CCB90, 0x1200), (BANK, 0x1CDD94, 0x2000),
                          (0x01B4F07E, 0x1CFD98, 0x300), (0x01832350, 0x1D1CB4, 0x400)):
        write(va, cn2[off:off + size])
    write(STACK - 0x400, bytes(0x400))
    write(ARGS, struct.pack('<III', OUT, ARGS + 0x100, ARGS + 0x400))
    # r0 -> output pointer table; r1 -> ctx pointer table. Mode and native
    # adjustment fields are zero. No optional source/override is enabled.
    vm.mem_write(ARGS + 0x100, bytes(0x800))
    reads, writes = set(), set()

    def trace(machine, pc, size, _):
        assert any(start <= pc and pc + size <= end for start, end in CODE), hex(pc)

    def read(_machine, _access, addr, _size, _value, _data):
        if BANK <= addr < BANK + 0x2000:
            reads.add(addr)

    def record_write(_machine, _access, addr, size, _value, _data):
        if OUT <= addr < OUT + 0x1000:
            writes.update(range(addr - OUT, addr - OUT + size))

    write(OUT, bytes(0x1000))
    vm.hook_add(UC_HOOK_CODE, trace)
    vm.hook_add(UC_HOOK_MEM_READ, read)
    vm.hook_add(UC_HOOK_MEM_WRITE, record_write)
    packed = []
    for name, entry, key, start, end, offset in FIELDS:
        assert struct.unpack_from('<II', image, entry - CP_VA_BASE) == (key, start | 1), name
        vm.mem_write(STACK - 0x400, bytes(0x400))
        for reg, value in ((arm.UC_ARM_REG_R0, ARGS), (arm.UC_ARM_REG_R1, ARGS + 4),
                           (arm.UC_ARM_REG_SP, STACK)):
            vm.reg_write(reg, value)
        reads.clear()
        writes.clear()
        vm.emu_start(start | 1, end, count=2000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == end, name
        assert BANK + 0x1200 in reads, name
        assert all(BANK + 0x1250 + 2 * i in reads for i in range(24)), name
        assert writes == set(range(offset, offset + 16)), (name, writes)
        packed.append(struct.unpack('<8h', vm.mem_read(OUT + offset, 16)))
    return tuple(packed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--template', type=Path, default=TEMPLATE, help='stock CN2 (SHA-256 checked)')
    parser.add_argument('--observations', type=Path, default=OBSERVATIONS)
    args = parser.parse_args()
    packed = replay(args.template)
    doc = json.loads(args.observations.read_text(encoding='utf-8'))
    standard, = {item['named_standard'] for item in doc['inputs']}
    expected = tuple(map(tuple, doc['observations'][standard]['fields']['cc1']))
    assert packed == expected, (packed, expected)
    for (name, _, key, _, _, offset), values in zip(FIELDS, packed):
        print(f'CC1 {name}: key={key:#x} out[0]+{offset:#x}: {values}')
    print('4.00 stock writer replay matches named Standard SR2 observations (24/24)')


if __name__ == '__main__':
    main()
