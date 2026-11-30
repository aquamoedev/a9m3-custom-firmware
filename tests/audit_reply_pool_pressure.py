"""Run the installed CP dispatcher and factory variable-size allocator under pressure.

Only for ILCE-9M3 4.00. One simulated AP queue, an empty but sufficiently large
pool, and uncontended locks. Stop at the native kernel wait; no OS scheduling,
physical transport, capture, JPEG, or SD card is emulated. No device I/O.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
from unicorn import arm_const as arm
from factory_still_job_buffers import VA_BASE, STOCK, CP_SHA

ENTRY, NATIVE, RETURN = 0x38E2AC, 0x38E2B4, 0x420F00
RAM, DST, STACK = 0x4000000, 0x80020002, 0x400F000
QUEUE, POOL, MSG = RAM+0x100, RAM+0x200, RAM+0x500
ALLOC, POOL_ALLOC, WAIT = 0x5BB39C, 0x5BC510, 0x649AF4
R0, R1, R2, R3 = arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3


def run(folder, expect_wait):
    manifest = json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))
    cp = (folder/'cp/cpapp-b.bin').read_bytes()
    stock = STOCK.read_bytes()
    assert manifest['target'] == 'ILCE-9M3 4.00' and hashlib.sha256(stock).hexdigest() == CP_SHA
    assert hashlib.sha256(cp).hexdigest() == manifest['cpapp']['sha256_out']
    for lo, hi in ((0x95AAEA, 0x95AB24), (0x504F60, 0x504FE2),
                   (ALLOC, 0x5BB468), (0x5BB7DC, 0x5BB980), (POOL_ALLOC, 0x5BC67E)):
        assert cp[lo-VA_BASE:hi-VA_BASE] == stock[lo-VA_BASE:hi-VA_BASE]

    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    vm.mem_map(VA_BASE, (len(cp)+4095) & ~4095)
    vm.mem_write(VA_BASE, cp)
    vm.mem_write(0x10A000, bytes(0x6000))  # private zero-init; a not-ready reply uses the same sender
    vm.mem_map(RAM, 0x10000)
    def word(addr, value): vm.mem_write(addr, struct.pack('<I', value))
    word(QUEUE+0x18, POOL)
    word(POOL+0x10, 0x1000)  # pool capacity >= request, free list empty
    word(MSG-12, DST)
    word(MSG-8, 32)
    vm.mem_write(MSG, struct.pack('<BBH7I', 5, 1, 0x41F0, 0x41394C54, 17, 0, 0, 0, 0, 0))
    outer, attempts, waits, handoff = [], [], [], []
    def observe(mu, pc, size, _):
        reg = mu.reg_read
        if pc == ALLOC:
            assert (reg(R0), reg(R2)) == (DST, 32)
            outer.append(reg(R3)); return
        if pc == POOL_ALLOC:
            assert (reg(R0), reg(R1)) == (POOL, 128)
            attempts.append(reg(R2)); return
        if pc == WAIT:
            waits.append(reg(R0)); mu.emu_stop(); return
        if pc == NATIVE:
            handoff.append((reg(R0),reg(R1))); mu.emu_stop(); return
        if pc == 0xC863B8:  # queue lookup
            assert reg(R0) == 2
            mu.reg_write(R0, QUEUE)
        elif pc in (0x6487E0, 0x64A0E4):  # kernel pre-wait book-keeping
            mu.reg_write(R0, 0)
        # Remaining stubs: old reply trace, allocation pressure notification,
        # pool lock/unlock. They do not modify the free list in this schedule.
        mu.reg_write(arm.UC_ARM_REG_PC, reg(arm.UC_ARM_REG_LR))
    for address in (ALLOC, POOL_ALLOC, WAIT, NATIVE, 0xC863B8, 0x6487E0, 0x64A0E4,
                    0xBBA6E2, 0x5B9C3C, 0xC861FA, 0xC86256):
        vm.hook_add(UC_HOOK_CODE, observe, begin=address, end=address)
    def dispatch():
        for k,v in ((R0,MSG),(R1,DST),(arm.UC_ARM_REG_SP,STACK),(arm.UC_ARM_REG_LR,RETURN|1)):
            vm.reg_write(k,v)
        vm.emu_start(ENTRY|1,RETURN,count=20000)
        return vm.reg_read(arm.UC_ARM_REG_PC)
    pc = dispatch()
    if expect_wait:
        assert (outer,attempts,waits,pc) == ([1],[0,1],[0xFFFFFFFF],WAIT), (outer,attempts,waits,hex(pc))
        print(folder.name, 'entered native wait(-1); no dispatcher return observed')
    else:
        assert (outer,attempts,waits,pc) == ([0],[0],[],RETURN), (outer,attempts,waits,hex(pc))
        assert vm.reg_read(R0) == 1 and vm.reg_read(arm.UC_ARM_REG_SP) == STACK
        vm.mem_write(MSG, struct.pack('<BBH',5,0,0x402F))
        assert dispatch() == NATIVE and handoff == [(MSG,DST)] and attempts == [0]
        print(folder.name, 'one empty-pool attempt; private dispatch returned; next native request passed through')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('components', type=Path)
    parser.add_argument('--expect-native-wait', action='store_true')
    args = parser.parse_args()
    run(args.components, args.expect_native_wait)
