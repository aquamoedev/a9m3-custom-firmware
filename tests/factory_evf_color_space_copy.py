"""Minimal offline counterexample for the A9M3 4.00 CP EVF color input.

Unicorn executes stock 0x4044 payload load/store, both stock copy call
sites and their ARM memcpy, and the EVF descriptor path through +0x34.
The fixture supplies the record bytes, mode 0, the caller's context
pointer/stack, and the order of calls. It does not run AP packing, CP
dispatch, EVF scheduling or downstream rendering, or identify a menu slot.
"""

import hashlib
from pathlib import Path
import struct

import unicorn as uc
from unicorn import arm_const as arm


STOCK = (Path(__file__).resolve().parents[2] / 'unpacked/a9m3_fw/firmware.tar_unpacked'
         / '0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin')
STOCK_SHA = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
BASE, PAGE = 0x108000, 0x1000
CURRENT, STAGING, M, CONTEXT = 0x016B7BC8, 0x017C9D00, 0x017CFF78, 0x01B1A3E0
MODE, COLOR = 0xAEC, 0xAFC
RAM, SP = 0x04100000, 0x04100800
RECORD, DESC, CALLER, NESTED = RAM, RAM + 0x20, RAM + 0x280, RAM + 0x300

RECEIVE = (0x38744C, 0x38745A)
FIRST = (0xBC835E, 0xBC8376)
SECOND = (0x52EC00, 0x52EC14)
LOAD_M = (0x2563BC, 0x2563C0)
CONSTRUCT = (0x2567AA, 0x256898)
READ_COLOR, WRITE_COLOR = 0x256890, 0x256894
# End-exclusive ranges hashed from the CP database through IDA MCP.
SLICES = {
    RECEIVE: '5ba3dad55cd2e70615cd2f55e965c1dd72861111a4c07acb581b9df0c03912b9',
    FIRST: '7e9a093c7134296c2b44366fc4b34303bd2afde963b56f78058247cdf7a1d718',
    SECOND: '9417072546e5285b075166c87ff3efcd3ce03d98bde9ac6f854425553939dd0f',
    LOAD_M: '88c3a2bf31b0cf1b2c187a20e0016630b986b1ad27663d473d4c129f94ae1776',
    CONSTRUCT: '8f0daf4827938f1bd3bd20c01bc026fbff21bfa40997fc53ab46a5b699c9eef1',
    (0x95AE18, 0x95AE22): 'aa9d03f5770a5bd536442e87d6001e674c9ea691e13697215ebfab8416b032aa',
    (0x6750C0, 0x675178): '89160707d40aeed2080117186e1529bda23b0aef9565e9cf6ab780226c91d383',
}
ARG_REGS = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2)


def main():
    raw = STOCK.read_bytes()
    if hashlib.sha256(raw).hexdigest() != STOCK_SHA:
        raise ValueError('A9M3 4.00 CP image SHA-256 mismatch')

    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    pages = set()

    def map_span(addr, size):
        for page in range(addr & -PAGE, (addr + size + PAGE - 1) & -PAGE, PAGE):
            if page not in pages:
                vm.mem_map(page, PAGE)
                pages.add(page)

    for (start, stop), digest in SLICES.items():
        data = raw[start - BASE:stop - BASE]
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f'CP slice at {start:#x} does not match IDA SHA-256')
        map_span(start, stop - start)
        vm.mem_write(start, data)
    for addr, size in ((CURRENT, 0xEF4), (STAGING, 0xFB0), (M, 0xFB0),
                       (CONTEXT, 4), (RAM, PAGE)):
        map_span(addr, size)

    def put(addr, value):
        vm.mem_write(addr, struct.pack('<I', value))

    def word(addr):
        return struct.unpack('<I', vm.mem_read(addr, 4))[0]

    def reg(number):
        return vm.reg_read(number)

    trace = []

    def on_code(_, addr, size, __):
        if not any(start <= addr and addr + size <= stop for start, stop in SLICES):
            raise RuntimeError(f'unexpected CP instruction at {addr:#x}')
        if addr in (0xBC8372, 0x52EC10, 0x6750C0):
            trace.append((addr, *(reg(r) for r in ARG_REGS)))
        elif addr == READ_COLOR:
            trace.append((addr, reg(arm.UC_ARM_REG_R11) + COLOR))
        elif addr == WRITE_COLOR:
            trace.append((addr, reg(arm.UC_ARM_REG_R8) + 0x34, reg(arm.UC_ARM_REG_R2)))

    vm.hook_add(uc.UC_HOOK_CODE, on_code)

    def run(span):
        start, stop = span
        trace.clear()
        vm.emu_start(start | 1, stop, count=8192)
        if reg(arm.UC_ARM_REG_PC) != stop:
            raise RuntimeError(f'CP slice at {start:#x} did not reach {stop:#x}')

    def update(color):
        vm.mem_write(RECORD + 8, bytes((color,)))  # Synthetic 0x4044 payload.
        vm.reg_write(arm.UC_ARM_REG_R0, RECORD)
        run(RECEIVE)

    def copy(span, call, dst, src, size):
        if span == SECOND:
            vm.reg_write(arm.UC_ARM_REG_R9, src)  # Caller context at 0x52EC00.
        run(span)
        assert trace == [(call, dst, src, size), (0x6750C0, dst, src, size)], trace
        assert vm.mem_read(dst, size) == vm.mem_read(src, size)

    def first():
        copy(FIRST, 0xBC8372, STAGING, CURRENT, 0xEF4)

    def second():
        copy(SECOND, 0x52EC10, M, STAGING, 0xFB0)

    def check(label, expected):
        put(DESC + 0x34, 0xA5A5A5A5)
        vm.reg_write(arm.UC_ARM_REG_R2, CONTEXT)
        run(LOAD_M)
        assert reg(arm.UC_ARM_REG_R11) == M
        run(CONSTRUCT)
        assert trace == [(READ_COLOR, M + COLOR), (WRITE_COLOR, DESC + 0x34, expected[-1])], trace
        observed = (*[word(obj + COLOR) for obj in (CURRENT, STAGING, M)],
                    vm.mem_read(DESC + 0x34, 1)[0])
        assert observed == expected, (label, observed, expected)
        assert word(DESC + 0x34) == (0xA5A5A500 | observed[-1])
        assert word(CURRENT + MODE) == word(M + MODE) == vm.mem_read(DESC + 0x2E, 1)[0] == 0
        print(f'{label}: current={observed[0]} staging={observed[1]} '
              f'M={observed[2]} descriptor+0x34={observed[3]}')

    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_R8, DESC)
    put(CONTEXT, M)
    put(SP + 0x2C, CALLER)
    put(CALLER + 0xC, NESTED)
    # Mode 0 throughout; nonzero canaries exercise both full copy spans.
    put(CURRENT + 0xEF0, 0x13579BDF)
    put(STAGING + 0xFAC, 0x2468ACE0)
    update(0)
    first()
    second()
    check('A baseline', (0, 0, 0, 0))
    update(1)
    check('B received, no copy', (1, 0, 0, 0))
    first()
    check('B after first copy', (1, 1, 0, 0))
    second()
    check('B after second copy', (1, 1, 1, 1))
    print('PASS: descriptor follows the EVF work copy; mode stays 0')


if __name__ == '__main__':
    main()
