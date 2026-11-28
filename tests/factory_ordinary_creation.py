"""Capture arguments for the photo adapter from audited CP Thumb slices.

The test supplies the allocated address, stack, descriptor callback and
request/snapshot IDs. The native prologues, calls, saved words, ID copy and
CMP execute. The rest of the allocator/initializer and Image::Create do not.
"""
import struct

from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc, arm_const as arm


SNAPSHOT_ID = 0x017B8320
REQUEST_ID = 0x01AEE77C
TASK_ID = 0x5D0C

# Stock bytes at the indicated VAs, read with IDA MCP.
CODE = {
    0x4C2C5E: 'fef719fb',
    0x4C1294: 'f0b503af2de9000f85b0904689468246',
    0x4C12A8: '8346',  # the preceding ordinary pool take is test-supplied
    0x4C1426: '59469847',
    0xBA746C: '8368084611461847',
    0xBA5594: 'f0b503af2de9000f8bb00446',
    0x4C32CA: 'd8f8000044f80900',
    0xBA55D6: '45f60c50205802f06ff9',
    0xBA78BE: 'd0b502af82b048f22034c0f27b1423688342',
}


def capture_comparison(outer_sp, task, request_id, snapshot_id):
    """Return ((allocation SP, saved outer LR, task), CMP-site words)."""
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    descriptor = 0x04400000
    for page in sorted({addr & ~0xFFF for addr in (
        *CODE, outer_sp - 0xA0, descriptor, REQUEST_ID, SNAPSHOT_ID, task + TASK_ID
    )}):
        vm.mem_map(page, 0x1000)
    for addr, code in CODE.items():
        vm.mem_write(addr, bytes.fromhex(code))

    def put_word(addr, value):
        vm.mem_write(addr, struct.pack('<I', value))

    def word(addr):
        return struct.unpack('<I', vm.mem_read(addr, 4))[0]

    def run(start, stop):
        vm.emu_start(start | 1, stop, count=40)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop

    put = vm.reg_write
    get = vm.reg_read
    put_word(descriptor + 8, 0xBA5595)
    put_word(REQUEST_ID, request_id)
    put_word(SNAPSHOT_ID, snapshot_id)
    put(arm.UC_ARM_REG_SP, outer_sp)
    run(0x4C2C5E, 0x4C12A4)
    put(arm.UC_ARM_REG_R0, task)
    alloc_sp = get(arm.UC_ARM_REG_SP)
    take = alloc_sp, word(alloc_sp + 0x34), get(arm.UC_ARM_REG_R0)
    run(0x4C12A8, 0x4C12AA)

    put(arm.UC_ARM_REG_R0, descriptor)
    put(arm.UC_ARM_REG_R2, 0)
    put(arm.UC_ARM_REG_R3, 0xBA746D)
    run(0x4C1426, 0xBA55A0)

    put(arm.UC_ARM_REG_R8, REQUEST_ID)
    put(arm.UC_ARM_REG_R9, TASK_ID)
    run(0x4C32CA, 0x4C32D2)
    assert word(task + TASK_ID) == request_id
    run(0xBA55D6, 0xBA78CE)
    sp = get(arm.UC_ARM_REG_SP)
    assert get(arm.UC_ARM_REG_R4) == SNAPSHOT_ID
    site = (sp, get(arm.UC_ARM_REG_LR), word(sp + 8), word(sp + 0x14),
            word(sp + 0x64), word(sp + 0x9C),
            get(arm.UC_ARM_REG_R0), get(arm.UC_ARM_REG_R3))
    run(0xBA78CE, 0xBA78D0)
    assert bool(get(arm.UC_ARM_REG_CPSR) & (1 << 30)) == (request_id == snapshot_id)
    return take, site
