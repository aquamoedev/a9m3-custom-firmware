"""Offline 4.00 EVF Gamma replay: upstream mode predicate -> stock row/record.

Run with Unicorn: python -B tests/factory_evf_st_row.py
The shared fixture checks the stock CP image SHA-256. No code or table patches.
"""

import hashlib
import struct

import unicorn as uc
from unicorn import arm_const as arm

from factory_evf_rebuild import (
    ACTIVE, BASE, CALLBACK, CALLBACK_SLOT, CODE, DIVISIONS, PAGE, PARAMS, PARAMS_SIZE,
    RECORD_SIZE, SLOTS, STOCK_RECORDS, STOCK_SHA, STOP, TABLE, WORK, Y, Y_SIZE,
    FactoryEvfRebuild, RecordRead, TEST_RECORD,
)


STACK, OBJECT, RETURN = 0x04100800, 0x04200000, 0x04300000
CFG = PARAMS + 0x30
EXTRA_CODE = (
    (0xB70D42, 0xB70DE4), (0xB70070, 0xB70098), (0xB700F8, 0xB703C0),
    (0xB6E7EC, 0xB6E808), (0xB73B18, 0xB73B1C), (0xB73B46, 0xB73B4A),
    (0x91CCF4, 0x91CD0E), (0x92E9EE, 0x92EA10),
    (0x92EA30, 0x92EA42), (0x92EA5A, 0x92EA60), (0x92EAE4, 0x92EAEA),
    (0x92EB12, 0x92EB1C), (0x92EEBE, 0x92EEC2),
)


def _produce(stock, mode, state):
    if mode not in (0, 1, 2) or state not in (0, 1):
        raise ValueError("expected obj+0xE24 in (0,1,2) and obj+0x4DC in (0,1)")
    if hashlib.sha256(stock).hexdigest() != STOCK_SHA:
        raise ValueError("expected the original A9M3 4.00 CP image")
    mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    mu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    code = {p for lo, hi in CODE + EXTRA_CODE for p in range(lo & -PAGE, hi, PAGE)}
    data = {0x109E000, 0x109F000, 0x10A0000, TABLE & -PAGE}
    for page in code | data:
        mu.mem_map(page, PAGE)
        mu.mem_write(page, stock[page - BASE:page - BASE + PAGE])
        mu.mem_protect(page, PAGE, uc.UC_PROT_READ | (uc.UC_PROT_EXEC if page in code else 0))
    for base, size in ((0x02059000, 3 * PAGE), (0x0204F000, 3 * PAGE),
                       (0x0205E000, PAGE), (0x01AB8000, PAGE),
                       (0x01BD4000, PAGE), (0x01B76000, PAGE),
                       (STACK & -PAGE, 2 * PAGE), (OBJECT, PAGE)):
        mu.mem_map(base, size, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

    def put(addr, value):
        mu.mem_write(addr, struct.pack('<I', value))

    def get(addr):
        return struct.unpack('<I', mu.mem_read(addr, 4))[0]

    faults = []
    reads = {}
    read_regs = {0xB6E802: arm.UC_ARM_REG_R0,
                 0x482C20: arm.UC_ARM_REG_R1, 0x482F70: arm.UC_ARM_REG_R6,
                 0x4839BA: arm.UC_ARM_REG_R4}

    def observe(vm, pc, _size, _data):
        if pc in read_regs:
            reads.setdefault(pc, []).append(vm.reg_read(read_regs[pc]))

    def unmapped(_vm, _access, addr, size, _value, _data):
        faults.append((hex(addr), size))
        return False

    mu.hook_add(uc.UC_HOOK_CODE, observe)
    mu.hook_add(uc.UC_HOOK_MEM_UNMAPPED, unmapped)

    def run(entry, stop, **regs):
        for k, value in regs.items():
            mu.reg_write(getattr(arm, f'UC_ARM_REG_{k.upper()}'), value)
        try:
            mu.emu_start(entry | 1, stop, count=100_000)
        except uc.UcError as exc:
            raise AssertionError(f'{entry:#x}: PC={mu.reg_read(arm.UC_ARM_REG_PC):#x}, {faults}') from exc
        assert mu.reg_read(arm.UC_ARM_REG_PC) == stop

    # Zeroed startup RAM: no source, cache, reference or late overrides;
    # native selector word is stock, active index = 0. Use the real callback
    # initializer with the same block/wrapper addresses as its LV caller.
    run(0xB70D42, RETURN, sp=STACK, lr=RETURN | 1, r1=CFG - 4, r2=SLOTS[0] + WORK - 4)
    assert get(CALLBACK_SLOT - 12) == 0xB70225
    assert get(CALLBACK_SLOT) == CALLBACK | 1
    assert mu.mem_read(ACTIVE, 1) == b'\0'
    assert mu.mem_read(PARAMS, 1) == b'\0'

    # Partial caller object: base mode +0x318 = 0, override mode +0xD4C = 0,
    # +0xE24 = 0 or 1 (native helper returns 1 or 0), +0x788 = 3 to avoid
    # the separate row-31 override. All other packet fields are neutral zero
    # apart from the native constant at +0x3C and the fixture column byte.
    # Packet +0x2A is a valid column (6). The column enable
    # remains zero, so the selector also independently defaults to column 6.
    put(OBJECT + 0x4DC, state)
    put(OBJECT + 0xE24, mode)
    put(OBJECT + 0x788, 3)
    mu.mem_write(STACK + 0xBA, b'\x06')
    run(0x92E9EE, 0x92EA10, sp=STACK, r8=OBJECT)
    run(0x92EA30, 0x92EA42)
    run(0x92EA5A, 0x92EA60)
    run(0x92EAE4, 0x92EAEA)
    selector = int(mode == 0)
    assert bytes(mu.mem_read(STACK + 0x98, 4)) == bytes((selector, 0, 0, state != 1))
    run(0x92EB12, 0x92EB1C)
    assert get(CFG) == get(CFG + 0xC) == 0
    assert get(CFG + 0x28) == 3
    assert bytes(mu.mem_read(CFG + 4, 3)) == bytes((selector, 0, state != 1))
    for offset in (0x2C, 0x34, 0x3B, 0x3C):
        assert mu.mem_read(CFG + offset, 1) == b'\0'
    assert reads[0xB6E802] == [1] and mu.mem_read(PARAMS, 1) == b'\1'
    return mu, run, reads


def produced_params(stock: bytes, mode: int, state: int) -> bytes:
    """Return native [PARAMS, PARAMS + 0x70) for the bounded cm=0 LV caller.

    stock is the verified CP image bytes (e.g. FactoryEvfRebuild().stock).
    mode models caller obj+0xE24 (including initialization value 2);
    state is the native Setting Effect field, 0 (on) or 1 (off).
    The result includes the dirty byte set by the native producer and can
    be passed unchanged to FactoryEvfRebuild.rebuild(params_snapshot=...).
    """
    mu, _, _ = _produce(stock, mode, state)
    return bytes(mu.mem_read(PARAMS, PARAMS_SIZE))


def replay(stock, mode, state, row, record, endpoint):
    mu, run, reads = _produce(stock, mode, state)

    def get(addr):
        return struct.unpack('<I', mu.mem_read(addr, 4))[0]

    reads.clear()  # Do not count the initialization rebuild.
    work = SLOTS[1] + WORK
    run(0x92EEBE, STOP)
    assert reads == {0x482C20: [int(mode == 0)], 0x482F70: [record], 0x4839BA: [record]}, reads
    assert get(TABLE + 4 * (7 * row + 6)) == record
    assert (get(work + 0x10), get(work + 0x14), mu.mem_read(work + 0x18, 1)[0]) == (row, row, 6)
    assert get(work + 8) == work + Y
    assert get(work + 12) == work + DIVISIONS
    assert bytes(mu.mem_read(work + Y, 0x204)) == bytes(mu.mem_read(record, 0x204))
    assert struct.unpack('<12I', mu.mem_read(work + DIVISIONS, 48)) == tuple(mu.mem_read(record + 0x204, 12))
    assert get(work + Y + 0x200) == endpoint
    print(f'cm=0 obj+E24={mode} obj+4DC={state}: row={row}/6 ref={row} record={record:#010x} '
          f'work={work:#010x} y_ptr={get(work + 8):#010x} Y[128]={endpoint}')


def check_snapshot_rebuild(factory):
    for state in (1, 0):
        for mode, row in ((1, 0), (2, 0), (0, 10)):
            params = produced_params(factory.stock, mode, state)
            work, companion = factory.rebuild(params_snapshot=params, active_bank=state)
            ptr = STOCK_RECORDS[row, 6]
            assert (companion.main_row, companion.column, companion.reference_row) == (row, 6, row)
            assert work.record_reads == (RecordRead(1, ptr, ptr), RecordRead(2, ptr, ptr))
            assert work.direct_y == work.y == struct.unpack_from('<129I', factory.stock, ptr - BASE)

    params = produced_params(factory.stock, 0, 1)
    row0, row10 = (STOCK_RECORDS[row, 6] for row in (0, 10))
    replacement = factory.stock[row0 - BASE:row0 - BASE + RECORD_SIZE]
    override = bytearray(replacement)
    override[Y_SIZE], override[Y_SIZE + 2] = override[Y_SIZE + 2], override[Y_SIZE]
    native, native_meta = factory.rebuild(params_snapshot=params)
    derived, derived_meta = factory.rebuild(params_snapshot=params, record_replacement=replacement)
    late, late_meta = factory.rebuild(params_snapshot=params, late_override=override)
    assert derived.record_reads == (RecordRead(1, row10, TEST_RECORD),
                                    RecordRead(2, row10, TEST_RECORD + PAGE))
    assert derived_meta.main_row == 10 and derived.direct_y_source == TEST_RECORD
    assert late.record_reads == native.record_reads and late.direct_y_source == row10
    assert late.late_override and late.direct_y == native.y != late.y == derived.y
    assert late.divisions == tuple(override[Y_SIZE:Y_SIZE + 12]) != native.divisions
    assert late.x == native.x and late_meta == native_meta
    print('PASS: PARAMS snapshots, both stock reads, row 10 replacement and late override')


if __name__ == '__main__':
    factory = FactoryEvfRebuild()
    for state in (1, 0):
        replay(factory.stock, 1, state, 0, STOCK_RECORDS[0, 6], 130946)
        replay(factory.stock, 2, state, 0, STOCK_RECORDS[0, 6], 130946)
        replay(factory.stock, 0, state, 10, STOCK_RECORDS[10, 6], 122368)
    check_snapshot_rebuild(factory)
