"""Offline replay helpers for Route 2. Never import sampling or device tools."""
from functools import lru_cache
from pathlib import Path
import hashlib
import struct

from unicorn import arm_const as a
from lens_unlock_replay import STATE, ARG, OUT, STACK
from test_lens_wait_chain import fixture as wait_fixture, EXCLUSION, LENS_WAIT, NOW

ROOT = Path(__file__).resolve().parents[1]
GM, SAM, SIG = 0x807D, 0xC932, 0xC583
CAPTURES = {
    GM: ('gm100-ro', '6fc3c3f3ec940f146917b78fd7660a3040efba05531a1977d2123582c73d156f'),
    SAM: ('c932-ro', '5a1d251873baac11e7f34d64ef72b24133b09f3072e8c3acc1704d23ee956682'),
    SIG: ('c583-ro', 'd810e7ba81753e5a288d331810ec7c587eaafee4ed7e6d2688763523bd123861'),
}
P, CHILD = STATE, 0x2120000
SYNC, HOLDER, CACHE = 0x17C9D00, 0x17DC468, 0x17DF6A0
LC, CTX, DRIVER = 0x1390938, 0x16BEBA0, 0x16B7BC8
LIF, BL, SEQ = 0x20FCEB0, 0x17B0B28, 0x1A12130
FORMATS = {0x1267076: 'lastFD', 0x12670BA: 'expOffset', 0x1267100: 'firstFD', 0x126677A: 'imager'}


@lru_cache(None)
def capture(ident):
    folder, digest = CAPTURES[ident]
    files = sorted((ROOT / 'build' / folder).glob('????????.bin'))
    data = {int(f.stem, 16): f.read_bytes() for f in files}
    check = hashlib.sha256()
    for va, block in data.items():
        check.update(struct.pack('<II', va, len(block)))
        check.update(block)
    if check.hexdigest() != digest:
        raise ValueError(f'Missing or changed local CP samples: {folder}')
    return data


def word(vm, address):
    return struct.unpack('<I', vm.read(address, 4))[0]


def regs(vm, **kw):
    for key, value in kw.items():
        vm.u.reg_write(getattr(a, 'UC_ARM_REG_' + key.upper()), value)


def setup(image, ident=SIG):
    vm, vm_events = wait_fixture(image, NOW)
    vm.services = vm.boundaries.copy()
    vm.events = vm_events
    vm.boundaries = {}
    if ident == GM:
        vm.u.mem_map(0x8F56000, 0x4000)
    # Never overlay captured CODE on the program being tested.
    for va, data in capture(ident).items():
        if 0x1374000 <= va < 0x2200000 or va == 0x8F57D70:
            vm.u.mem_write(va, data)
    assert word(vm, CTX) == SYNC and word(vm, SYNC+0x7D4) == 3
    assert word(vm, SYNC+0x601C) == 0x2163CB4 and word(vm, 0x21643C4) == 4
    assert word(vm, 0x1AAF528) == LIF and vm.read(LIF+43, 2) == struct.pack('<H', ident)
    # Synthetic capture context. This object was not active in the idle captures.
    for off, value in ((0x5B98, CHILD), (0x16F4, 4), (0xBEC, 4), (0x6800, 1), (0x64, 1)):
        vm.word(P+off, value)
    vm.byte(P+0xC02, 1)
    vm.byte(P+0xA41, 1)
    vm.word(P+0x54, word(vm, SYNC+0x12C))
    vm.u.mem_write(P+0x58, vm.read(SYNC+0x130, 7))
    vm.word(P+0x5D0C, 0)
    vm.word(0x17B8320, 0)
    return vm


def rate(vm, selector, fps):
    for start in (SYNC+0x12C, P+0x54, DRIVER+0x12C):
        vm.word(start, selector)
        vm.byte(start+4+(selector+1) % 4, fps)


def gates(vm):
    # Separate actual LC_Out and parent producer windows, including the memcpy.
    vm.word(STACK+0xC, CTX)
    regs(vm, r6=LC, r5=SYNC+0x4548, r4=0)
    vm.run(0x3EA85E, end=0x3EA878)
    assert 0x6750C0 in vm.trace and word(vm, LC+0x308) == word(vm, SYNC+0x4850)
    regs(vm, r9=CTX, r10=P+0x3CFC)
    vm.run(0x3DAD84, end=0x3DAD8E)
    return word(vm, SYNC+0x4850), word(vm, P+0x3D2C)


def returns(value):
    return lambda x: x.ret(value)


def sync_window(vm):
    # Auxiliary imager/drive services. BD193E, 554D54 and A1AB30 execute.
    vm.boundaries = {0x5549F0: returns(0xA000), 0x554CD4: returns(0),
                     0xA0F008: returns(0), 0xA0F7E6: returns(1)}
    regs(vm, r9=SYNC)
    vm.run(0x52DA20, end=0x52DB00)
    assert {0xBD193E, 0x554D54, 0xBD16D0, 0xA1AB2C, 0xA1AB30} <= set(vm.trace)
    return tuple(word(vm, SYNC+i) for i in (0x1E18, 0x1E20, 0x1E24, 0x1E28, 0x1E2C, 0x1E30))


def publish(vm):
    vm.word(HOLDER+0xC, SYNC+0xFB0)
    vm.word(STACK, P+0x5B98)
    regs(vm, r4=P, r9=HOLDER)
    vm.run(0xBA5890, end=0xBA58D8)
    return struct.unpack('<5I', vm.read(CACHE, 20))


def async_interval(vm):
    vm.word(STACK+0x24, P+0x20)
    vm.word(STACK+0x1C, 4)
    regs(vm, r8=P+0x5B98, r9=P)
    vm.run(0x4FA68C, end=0x4FA788)
    assert 0xBD18A2 in vm.trace and 0x554D54 in vm.trace
    return word(vm, P+0x9F4)


def post(vm):
    """Full 4FB4C8. Comparisons, both FD calculations and cache reads are live."""
    events = []

    def log(x):
        fmt, _, sync, asyncv = [x.u.reg_read(a.UC_ARM_REG_R0+k) for k in range(4)]
        events.append((FORMATS.get(fmt, hex(fmt)), sync, asyncv, (x.u.reg_read(a.UC_ARM_REG_LR) & ~1)-4))
        x.ret()

    vm.boundaries = {pc: returns(0) for pc in (0x4F95D8, 0xBB2CEA, 0xBB34CE, 0xBB50A2,
                                               0xBB4FBA, 0xBB27D0, 0xBB51CA, 0x4F9A80, 0xA22D0E)}
    vm.boundaries.update({0xBDF3E2: log, 0x4F9788: returns(ARG+0x100),
                          0xBB4F32: returns(1), 0xBB4F0A: returns(1)})
    vm.run(0x4FB4C8, P, OUT, ARG, 0)
    assert 0x4FB7D0 in vm.trace
    return events, word(vm, OUT+12), word(vm, OUT+0x24), vm.read(OUT, 0x30)


def boost(vm, mode, old):
    vm.boundaries = {0x566464: returns(0), 0xBDF3E2: returns(0)}
    vm.word(P+0x9F4, old)
    vm.word(CHILD+0x55C0, old)
    vm.u.mem_write(DRIVER+0x134, bytes([1, 0, 120]))
    vm.run(0xBB2DF6, P, mode)
    return 0xBD1884 in vm.trace, 0xBB2F16 in vm.trace, word(vm, P+0x9F4), word(vm, CHILD+0x55C0)


def bof(vm, q8, responded=False):
    """Initialize an active BOF case, with a pending or completed focus event."""
    vm.boundaries = vm.services.copy()
    for pc in (0x644D0C, 0x645164, 0x640580, 0xBB81C0, 0xBDE07A, 0xBDF3E2):
        vm.boundaries[pc] = returns(0)
    vm.u.mem_write(EXCLUSION, bytes(32))
    for off, val in ((0x228, 1), (0xBEC, 4), (0x170C, q8), (0xA28, 2), (0xA24, 1),
                     (0xA30, 0), (0x5B98, CHILD), (0x758, 10), (0x5D5C, 50), (0x6D0, 5)):
        vm.word(P+off, val)
    vm.word(CHILD+0x55BC, 2)
    vm.word(0x1B004F8, 12345)
    vm.word(0x1AA5184, 0)
    vm.word(0x1AA51D8, 1)
    vm.word(LENS_WAIT, 0x13B759C)
    vm.word(LENS_WAIT+16, 5)
    vm.byte(LENS_WAIT+20, 1)
    vm.byte(LENS_WAIT+21, 1)
    vm.word(LENS_WAIT+24, NOW)
    vm.word(LENS_WAIT+28, NOW)
    if responded:
        vm.run(0xB190F0)
        assert 0xB1A006 in vm.trace
    regs(vm, r4=P)
    vm.run(0x4DFB3E, end=0x4DFB96)
    return word(vm, P+0x6808), set(vm.trace)


def deadline(vm, q8, nominal, elapsed=0, focus=False, calculate_slow=False):
    """Join 4FD458, timestamp producer, full 503860 -> A900DA and callback.

    Keep the original frame layout and both vtable dispatches. OS services,
    imaging hardware, elapsed ticks and trigger timing are synthetic.
    """
    vm.boundaries = vm.services.copy()
    for pc in (0x644D0C, 0x645164, 0x640580, 0xBB81C0, 0xBDE07A, 0xAAAA94, 0xA845AE,
               0xA845BA, 0xAA352A, 0xAD1148, 0xBC13EE, 0xBB4D66, 0xA2F4CA, 0x3DDB80,
               0xA3F052, 0xBEAC10, 0xB0B2CA, 0xBDF3E2, 0xA0F008, 0xA0F504, 0xA0F0C2):
        vm.boundaries[pc] = returns(0)
    vm.boundaries.update({0xAA2772: returns(1), 0xA0F0BA: returns(0x2131000)})
    queue = []

    def enqueue(x):
        desc = x.u.reg_read(a.UC_ARM_REG_R1)
        queue.append((x.u.reg_read(a.UC_ARM_REG_R2), word(x, desc+8)))
        x.ret()

    vm.boundaries[0x566464] = enqueue
    vm.u.mem_write(EXCLUSION, bytes(32))
    vm.u.mem_write(SEQ, bytes(0x15A0))
    for addr, value in ((0x1A14210, SEQ), (SEQ, 0x1086A20), (SEQ+0x28, 7), (P+0x3D34, 7),
                        (P+0x228, 1), (P+0xBEC, 4), (P+0x9F4, nominal), (P+0x170C, q8),
                        (P+0x5B98, CHILD), (0x1A18BE8, 0x2130000), (0x1A18BE4, 0x2130100),
                        (0x1AA5184, 0), (0x1B004F8, NOW-elapsed), (0x1AA51D8, 1),
                        (P+0x7E4, 1000), (P+0x7F6, 1)):
        vm.word(addr, value & 0xFFFFFFFF)
    if calculate_slow:
        vm.run(0x4F01D4, P, P+0xA28, P+0xA2C)
    vm.run(0x4FD458, P)
    assert word(vm, P+0xA4C) == q8
    if not calculate_slow:
        # Isolate the deadline with a zero initial requested offset, including
        # 33/50 ms cases. A separate slow-path test retains actual A48/A50.
        vm.word(P+0xA48, 0)
        vm.word(P+0xA50, 0)

    def window(start, end):
        vm.trace.clear()
        regs(vm, sp=STACK, r0=P, r1=0)
        vm.u.emu_start(start | 1, end, count=30000)
        assert vm.u.reg_read(a.UC_ARM_REG_PC) == end

    window(0x4FBA80, 0xA8F33C)
    assert word(vm, SEQ+0x2C) == (NOW-elapsed) & 0xFFFFFFFF
    window(0x503860, 0xA8F924)
    trace = set(vm.trace)
    assert {0x503902, 0xA17ABC, 0xA933F8, 0xA8F7FC, 0xA900DA, 0xAA4010,
            0xA8E288, 0xAA35A6, 0xB19282} <= trace
    assert queue == [(0x1AA3838, 0xB192A3)]
    end = word(vm, SEQ+0x1C)
    assert end == word(vm, 0x1AA3838)
    vm.u.mem_write(LENS_WAIT, bytes(0x100))
    vm.word(LENS_WAIT, 0x13B759C if focus else 0x13B7584)
    vm.word(LENS_WAIT+8, 2)
    vm.word(LENS_WAIT+12, 1)
    vm.word(LENS_WAIT+16, 5 if focus else 0)
    vm.byte(LENS_WAIT+20, 1)
    vm.byte(LENS_WAIT+21, 1)
    vm.word(LENS_WAIT+0x44, 1)
    vm.word(0x1AA51D8, 1)
    vm.run(0xB192A2, 0x1AA3838)
    assert 0xB18962 in vm.trace and word(vm, LENS_WAIT+24) == end
    vm.boundaries[0x803750] = returns(end)
    wait = vm.run(0xB193CE, 0, q8, OUT)
    assert 0xB18C32 in vm.trace
    return word(vm, SEQ+4), (end-NOW) & 0xFFFFFFFF, wait, word(vm, OUT), trace
