"""Capture arguments for the photo adapter from audited CP Thumb slices.

The test supplies the allocated address, stack, descriptor callback and
request/snapshot IDs. The native prologues, calls, saved words, ID copy and
CMP execute. With refresh set, the test also supplies the CP state word and
executes the native flag producer, snapshot getter return and refresh branch.
The rest of the allocator/initializer and Image::Create do not execute.
"""
import struct

from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc, arm_const as arm


SNAPSHOT_ID = 0x017B8320
REQUEST_ID = 0x01AEE77C
TASK_ID = 0x5D0C
TASK_REFRESH = 0xC02
REFRESH_STATE = 0x01AEDA0C
REFRESH_BRANCH = 0xBA55FC
REFRESH_ON, REFRESH_OFF = 0xBA5600, 0xBA57EC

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

# IDA MCP slices, byte-matched against stock. On the mismatch path only, the
# opaque diagnostic is an explicit returning fixture, as in factory_photo_snapshot.
REFRESH_CODE = {
    0x4C32D2: 'dff217f3002818bf012084f8020c',
    0xBA2904: '4df60c20c0f2ae1000687047',
    0xBA55D6: (
        '45f60c50205802f06ff9064604f5087004f1200b019022f00cfd814694f8020c'
        '06f12008002800f0f680b5f58bfe'
    ),
    REFRESH_OFF: '58464146',
    0xBA78BE: (
        'd0b502af82b048f22034c0f27b14236883420cd041f63d01009041f65b00'
        '4ff4da72c0f22610c0f2261137f07bfd04f1080002b0d0bd'
    ),
    0xBC8008: '4cf26840c0f27d107047',
}
DIAGNOSTIC = 0xBDF3E2


def capture_comparison(outer_sp, task, request_id, snapshot_id, *, refresh=None):
    """Return (take, site), or (take, site, (SP, R4, R0)) at the refresh branch.

    R0 is the byte loaded from task+0xC02, not the earlier comparison result.
    SP at the branch is site[0]+0x18. Zero takes the branch that skips refresh.
    """
    if refresh not in (None, 0, 1):
        raise ValueError('refresh must be None, 0, or 1')
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    descriptor = 0x04400000
    code = CODE
    data = ()
    if refresh is not None:
        code = {**CODE, **REFRESH_CODE}
        if request_id != snapshot_id:
            code[DIAGNOSTIC] = '7047'  # Fixture: return from the diagnostic.
        data = (REFRESH_STATE, task + TASK_REFRESH)
    for page in sorted({addr & ~0xFFF for addr in (
        *code, *data, outer_sp - 0xA0, outer_sp - 1, descriptor, REQUEST_ID, SNAPSHOT_ID, task + TASK_ID
    )}):
        vm.mem_map(page, 0x1000)
    for addr, encoded in code.items():
        vm.mem_write(addr, bytes.fromhex(encoded))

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
    if refresh is not None:
        put_word(REFRESH_STATE, refresh)
        vm.mem_write(task + TASK_REFRESH, b'\xff')
        run(0x4C32D2, 0x4C32E0)
    run(0xBA55D6, 0xBA78CE)
    sp = get(arm.UC_ARM_REG_SP)
    assert get(arm.UC_ARM_REG_R4) == SNAPSHOT_ID
    site = (sp, get(arm.UC_ARM_REG_LR), word(sp + 8), word(sp + 0x14),
            word(sp + 0x64), word(sp + 0x9C),
            get(arm.UC_ARM_REG_R0), get(arm.UC_ARM_REG_R3))
    run(0xBA78CE, 0xBA78D0)
    assert bool(get(arm.UC_ARM_REG_CPSR) & (1 << 30)) == (request_id == snapshot_id)
    if refresh is None:
        return take, site

    run(0xBA78D0, REFRESH_BRANCH)
    decision = (get(arm.UC_ARM_REG_SP), get(arm.UC_ARM_REG_R4), get(arm.UC_ARM_REG_R0))
    assert decision == (site[0] + 0x18, task, refresh)
    assert bool(get(arm.UC_ARM_REG_CPSR) & (1 << 30)) == (decision[2] == 0)
    run(REFRESH_BRANCH, REFRESH_ON if decision[2] else REFRESH_OFF)
    return take, site, decision
