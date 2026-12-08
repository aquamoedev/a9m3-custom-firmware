"""Replay the inheriting continuation of an A9M3 4.00 CP still sequence.

The fixture represents an already accepted sequence (parent index 1 of 3)
on the 0x4C3C3C path. It supplies earlier readiness/status decisions, the
callback's stack and arguments, a successfully allocated successor, and
matched CP request/snapshot IDs for the native getter. It does not run the
scheduler, the allocator, the intervening non-color copies, or exposure.
The later develop constructor is invoked with the same child parameter block;
the fixture supplies this call edge, not the camera scheduler.
No AP sequence, test binding, or derived recipe token is introduced.
"""

import hashlib
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm


STOCK = (Path(__file__).resolve().parents[2] / 'unpacked/a9m3_fw/firmware.tar_unpacked'
         / '0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin')
STOCK_SHA = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
BASE, PAGE = 0x108000, 0x1000
CURRENT, SNAPSHOT = 0x016B7BC8, 0x017B8320
REQUEST, MAXIMUM, COUNTER = 0x01AEE77C, 0x01AEE78C, 0x01AEE790
PARENT, CHILD, STACK = 0x04100000, 0x04110000, 0x04120000
TASK_BYTES, INDEX, LIMIT = 0x6900, 0x220, 0x5D10
PARAMS, COPY_SIZE = 0x20, 0x200
SEED, GATE, COPY, INIT = 0x4BEBC6, 0x4C3D86, 0xBA5D56, 0xBA7146
MEMCPY, COPY_CALL, INDEX_STORE = 0x6750C0, 0xBA5D94, 0x4C31FC

# Input payload offset, offset from task, width. 0x4BEBC6 receives task+0x20.
FIELDS = (
    ('mode',        0xAEC, 0x138, 4),
    ('contrast',    0xAF0, 0x13C, 1),
    ('saturation',  0xAF4, 0x13D, 1),
    ('sharpness',   0xE62, 0x1FD, 1),
    ('color_space', 0xAFC, 0x144, 4),
)
A = (0, 9, 7, 5, 0)
B = (1, 2, 4, 6, 1)

# End-exclusive IDA MCP slices, checked against the stock image before use.
SLICES = (
    (SEED, 0x4BEC06, 'ba22131d7751292feb61e869496bde2580f568ba3bc08b517a4b369c037798cd'),
    (GATE, 0x4C3DA6, 'c72ed185daf4d9945e82b5b1115a2c1c1e98c373bc5eac187fbddc283cdff147'),
    (COPY, 0xBA5D98, '759cb5e7de2a84d38fa9d3cec36659dcdc274860a20e31efd8934e1be54f95a9'),
    (0xBA5D98, 0xBA5DAA, '32962a2d0773004b6b923330dd0bdec6202faa70954f50c777287efad30aeaca'),
    (MEMCPY, 0x675178, '89160707d40aeed2080117186e1529bda23b0aef9565e9cf6ab780226c91d383'),
    (INIT, 0xBA714C, '15987095679ff20a6f5d300cefc7198ec331f4da96698d811be43df5255f2e20'),
    (0x4C315C, 0x4C3200, '5c2319d446384c2084f7f41b29fa3d5336537aac73a83da883848734c3dc16e5'),
    (0xBA78BE, 0xBA78F4, '4aa8d15cc5f61884beee2887f9def620fded14c8c2e77d7716a8d5d246875913'),
    (0x257EF0, 0x257EF4, 'f6ce20de9b070a2851d25a7e6e9498bd88323d69df46d7b38e121732c8eac8fc'),
    (0x258062, 0x258136, '2ac2bc9173edfac2fe9b0e9ad28a63cd78cb43539a3c53064aff69a4eaaadb56'),
)
R0, R1, R2 = arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2
R3, R4, R5 = arm.UC_ARM_REG_R3, arm.UC_ARM_REG_R4, arm.UC_ARM_REG_R5


def replay(parent_colors, newer_colors):
    raw = STOCK.read_bytes()
    if hashlib.sha256(raw).hexdigest() != STOCK_SHA:
        raise ValueError('expected the stock A9M3 4.00 CP image')
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    mapped = set()

    def map_span(addr, size):
        for page in range(addr & -PAGE, (addr + size + PAGE - 1) & -PAGE, PAGE):
            if page not in mapped:
                vm.mem_map(page, PAGE)
                mapped.add(page)

    for start, end, digest in SLICES:
        part = raw[start - BASE:end - BASE]
        if hashlib.sha256(part).hexdigest() != digest:
            raise ValueError(f'stock bytes at {start:#x} do not match IDA')
        map_span(start, len(part))
        vm.mem_write(start, part)
    for addr, size in ((PARENT, TASK_BYTES), (CHILD, TASK_BYTES), (STACK, PAGE),
                       (CURRENT, 0xEF4), (SNAPSHOT, 0xF40), (REQUEST, 0x50)):
        map_span(addr, size)

    def write(addr, value, size=4):
        vm.mem_write(addr, value.to_bytes(size, 'little'))

    def read(addr, size=4):
        return int.from_bytes(vm.mem_read(addr, size), 'little')

    def seed_payload(payload, values):
        for (_, cp, _, size), value in zip(FIELDS, values, strict=True):
            write(payload + cp, value, size)

    def colors(addr, task):
        return tuple(read(addr + (offset if task else cp), size)
                     for _, cp, offset, size in FIELDS)

    trace = []

    def on_code(_, addr, size, __):
        if not any(start <= addr and addr + size <= end for start, end, _ in SLICES):
            raise RuntimeError(f'unexpected CP instruction at {addr:#x}')
        if addr in (COPY_CALL, MEMCPY):
            trace.append((addr, *(vm.reg_read(r) for r in (R0, R1, R2))))
        elif addr == INDEX_STORE:
            trace.append((addr, vm.reg_read(R4) + INDEX, vm.reg_read(R3)))

    vm.hook_add(uc.UC_HOOK_CODE, on_code)

    def run(start, end, registers):
        trace.clear()
        vm.reg_write(arm.UC_ARM_REG_SP, STACK + PAGE - 0x80)
        for register, value in registers.items():
            vm.reg_write(register, value)
        vm.emu_start(start | 1, end, count=4096)
        if vm.reg_read(arm.UC_ARM_REG_PC) != end:
            raise RuntimeError(f'CP slice at {start:#x} did not reach {end:#x}')

    payload = SNAPSHOT + 0x28
    seed_payload(payload, parent_colors)
    run(SEED, 0x4BEC06, {R0: PARENT + PARAMS, R1: payload})
    assert colors(PARENT, task=True) == parent_colors

    # Change both shared sources after constructing the parent.
    seed_payload(CURRENT, newer_colors)
    seed_payload(payload, newer_colors)
    write(REQUEST, 17)
    write(SNAPSHOT, 17)
    write(MAXIMUM, 3)
    write(COUNTER, 2)
    write(PARENT + INDEX, 1)
    write(PARENT + LIMIT, 3)
    write(CHILD + INDEX, 0xFFFFFFFF)
    write(PARENT + INDEX + 4, 0x13570224)
    write(PARENT + INDEX + 8, 0x24680228)
    write(CHILD + INDEX + 12, 0xabcdef01)
    write(PARENT + PARAMS, 0x13579BDF)
    write(PARENT + INDEX - 4, 0x2468ACE0)
    assert colors(CHILD, task=True) != parent_colors

    # Prove the parent passes the native continuation comparison. Stop at
    # BL BA7102; the wrapper/allocator and its successful return are fixtures.
    run(GATE, 0x4C3DA6, {R4: PARENT, R5: STACK + 0x100})
    run(COPY, 0xBA5D98, {R0: CHILD, R1: PARENT})
    args = (CHILD + PARAMS, PARENT + PARAMS, COPY_SIZE)
    assert trace == [(COPY_CALL, *args), (MEMCPY, *args)], trace
    inherited = vm.mem_read(CHILD + PARAMS, COPY_SIZE)
    assert inherited == vm.mem_read(PARENT + PARAMS, COPY_SIZE)
    assert colors(CHILD, task=True) == parent_colors and read(CHILD + INDEX) == 0xFFFFFFFF

    # Continue with the live registers from the memcpy return. The three
    # adjacent words are copied separately, beyond its 0x200 bytes.
    run(0xBA5D98, 0xBA5DAA, {})
    assert tuple(read(CHILD + INDEX + k) for k in (0,4,8,12)) == (
        1, 0x13570224, 0x24680228, 0xabcdef01)
    # Only now run the post-copy setup. The copied index is not the final one.
    run(INIT, 0x4C3200, {R0: CHILD})
    assert trace == [(INDEX_STORE, CHILD + INDEX, 2)], trace
    assert read(PARENT + INDEX) == 1 and read(CHILD + INDEX) == 2 and read(COUNTER) == 3
    assert vm.mem_read(CHILD + PARAMS, COPY_SIZE) == inherited
    assert colors(PARENT, task=True) == colors(CHILD, task=True) == parent_colors
    assert colors(CURRENT, task=False) == colors(payload, task=False) == newer_colors

    # Distinguish a read of the child's saved bytes from reads of the parent
    # or either shared source. Do not repopulate or reserialize child memory.
    obj = STACK + 0x200
    for (_, _, off, width), value in zip(FIELDS, newer_colors, strict=True):
        write(PARENT + off, value, width)
    dest = (0x2E, 0x33, 0x30, 0x34)
    for off in dest:
        write(obj + off, 0xEE, 1)
    reads = []
    vm.hook_add(uc.UC_HOOK_MEM_READ, lambda _, access, addr, size, value, data:
                reads.append((addr, size)))
    run(0x257EF0, 0x257EF4, {R0: obj, R4: CHILD + PARAMS})
    run(0x258062, 0x258136, {})
    observed = tuple(read(obj + off, 1) for off in dest)
    for i in (0, 1, 2, 4):
        _, _, off, width = FIELDS[i]
        assert (CHILD + off, width) in reads, reads
    expected = tuple(parent_colors[i] for i in (0, 1, 2, 4))
    assert observed == expected, (observed, expected)
    assert (CHILD + 0x1FD, 1) not in reads

    print('field order: ' + ', '.join(name for name, *_ in FIELDS))
    print(f'current/snapshot={colors(CURRENT, task=False)}')
    print(f'parent at copy={parent_colors} index={read(PARENT + INDEX)}')
    print(f'child={colors(CHILD, task=True)} inherited_index=1 final_index={read(CHILD + INDEX)} '
          f'next_counter={read(COUNTER)} develop_projection={observed}')


def main():
    for old, new in ((A, B), (B, A)):
        replay(old, new)
    print('PASS: successor inherited its parent and received a new index in both color orders')


if __name__ == '__main__':
    main()
