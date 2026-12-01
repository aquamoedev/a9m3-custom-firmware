"""Stock ILCE-9M3 4.00 CP replay, PREPAREDEV completion through DEV dispatch.

Earlier task creation/inheritance and arrival at the PREPAREDEV success
boundary are fixtures. The Image constructor and configuration writer run
as separate setup entries; their natural caller chain is not replayed.
A synchronous host FIFO stands in for the event/worker queue backends.
The worker receives the recorded payload through the stock drain suffix.
No host writes to the DEV descriptor or directly calls a DEV callback.
"""

import hashlib
from collections import deque
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm


STOCK = (Path(__file__).resolve().parents[2] / 'unpacked/a9m3_fw/firmware.tar_unpacked'
         / '0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin')
STOCK_SHA = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
BASE = 0x108000
I, T, OLD, TEMPLATE, NODE = 0x4100000, 0x4110000, 0x4120000, 0x4120100, 0x4120200
SP, RETURN = 0x4130F00, 0x4140000
TABLE = 0x1AFFFB8
COLORS = ((0x138, 4, 1), (0x13C, 1, 9), (0x13D, 1, 7), (0x1FD, 1, 5), (0x144, 4, 1))

# Half-open IDA MCP byte ranges, including literal/jump tables in code.
CODE = (
    (0xBADA0E, 0xBAEB7A, '7d1d1b2a6b4ae162b0042e1462e4fc3588ec573b76961869de565b9835d61514'),
    (0x4BBA20, 0x4BBB48, '77eeb9d5b76632b481d4d20295eda3bdaf3c8ee0a25cab4dba237997fd8f5e92'),
    (0x4D43CC, 0x4D457A, '20c48ce3af95aac7084c103ef9d6e12a899ae6bf59a38ca616dbe576daffb6c6'),
    (0x4D45AC, 0x4D4708, '34426a6e639245b597c2861d8658ddd4af9fcdb1af038c376a0580d0a90b1b01'),
    (0x4D6680, 0x4D66BA, 'c5ddc875f2b186862535aeab0779073ea16b823e04af58f603b75cc876614c66'),
    (0xBA9B16, 0xBA9BA4, '4d78d8069a7a21c8eb17eae97e9c3033d5cf242a4af7ae17aa365709dbb4a212'),
    (0x4C77DC, 0x4C7AFC, '77145842e3ad5ba688fc2a4203b5d907a0797afc4af20da019b3da3e225c3b0a'),
    (0xBA94D4, 0xBA9558, 'c6f1902feccb87cfc473e63cba2cd49cdc4629ba15e9ea0fd04331c6fc9eda7a'),
    (0xBA9558, 0xBA958C, 'cf53e7a963e9986e2ab33f26aa8b8d29b33423529910d02df8a889dd8fa58df4'),
    (0xBA2606, 0xBA2616, '7800079d5b7fb6d72f2cfe9ecfd6f7b0323387f5951bd23e27fdb8d801829385'),
    (0xBC2ABC, 0xBC2ADC, 'bf1c92902a914e20a7682e5922a07a7361946aac1da9b35261b33219035fa48e'),
    (0x4BBD2C, 0x4BBE3C, '853fa0072d4de55e63606ddfe319c3984da13ddfc8608c726cd4dd1bf1394521'),
    (0xBA7474, 0xBA747A, '7488dd9385c33bd002824486f586342b80d5b768f227fe3bdea5b88173c97da3'),
    (0xBAD212, 0xBAD270, 'e2a9b6e291ac142b425cc4fb7f7a2378e76e21cefe1390cfc2eab2845bacc9dc'),
    (0x4D0748, 0x4D087E, 'ac12894808e0065ea81af085e1dc8e7babd6d394b80bb62d604e0082fc787277'),
    (0x4D7FE8, 0x4D80B2, 'd8ca933e0c3d91994830d2d7611509e8633b007d726f168aeb19bd6e8a3e00ca'),
    (0x4D8C3C, 0x4D8DDE, 'fd9785bb6e56f7684df8d4c0dde4c3dc034df4b1934a1083db54c0136cf0843d'),
    (0x4D8DF2, 0x4D8DFE, 'f9e692ec5faf91410dbb346da8a6807959dd0a74e92ae42837fcb70d0de52447'),
    (0x6750C0, 0x675178, '89160707d40aeed2080117186e1529bda23b0aef9565e9cf6ab780226c91d383'),
)
DATA = (
    (0xD85C0C, 0xD85C10, '706a474b8e8d12fb007c11739e92706c02589c9b51cd60cf9458721dd0b3f7f9'),
    (0x4D4708, 0x4D472C, 'a5df8801efaa9eee66cdda102dc6c1c73d4a4f3bda36b6a603fbf9dfbdb30047'),
    (0x13BF69C, 0x13BF6CC, '248ce433ada29adcb0abb2b09ce0d9e9128daef189fb11527eb941d1dee89c9f'),
    (0x13BF8F4, 0x13BF924, '6f5f3d9c84fe8b550bf4431aa08a2abb569e040f56e70c18ef0db38edfd6454e'),
    (0x13BF984, 0x13BF9B4, '0ae7d8b97681c490e532830f9bffb769c334b8e8d0d7a9bdb70d37f5ba1906be'),
    (0x13BFBF4, 0x13BFC24, 'a986e099eb5ae9f96439e3ae47a23c54c97c57f1a7430534f61dce0181de9de2'),
)
R0, R1, R2, R3, R4, R5, R6, R7, R8 = range(arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R8 + 1)
PC, LR, STACK = arm.UC_ARM_REG_PC, arm.UC_ARM_REG_LR, arm.UC_ARM_REG_SP

# Return values are fixture choices. None leaves R0 unchanged, except for
# work-parameter generation, for which we also provide zeroed outputs.
STUBS = {
    0xBA2476: ('Image pool allocation', I),
    0xBDDFC4: ('config trace', None),
    0xBA1532: ('optional config-side request metadata lookup', 1),
    0x638814: ('worker unlock', None),
    0xBAAAD2: ('old worker ready list (empty)', 0),
    0xBAA7FA: ('old worker wait list (empty)', 0),
    0xBB3BCC: ('stage-selector trace', None),
    0x4F73B8: ('request-stage metadata helper', None),
    0xBB3B9E: ('DEV trace', None),
    0xBB35F8: ('diagnostic gate', 0),
    0x4C203C: ('DEV main resource allocation', 0),
    0x4C217C: ('DEV secondary resource allocation', 0),
    0xBB2B92: ('DEV auxiliary classifier', 0),
    0xBB677E: ('DEV mask update', None),
    0x4F9118: ('DEV work-parameter outputs', None),
}
BOUNDARIES = {0x566464, 0xBAA930, 0xBAA822, 0xBA2568, 0x4D81F0, RETURN}


def replay(raw, mode_override, fail_alloc=False):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    rom_size = (len(raw) + 0xFFF) & ~0xFFF
    vm.mem_map(BASE, rom_size)
    vm.mem_write(BASE, raw)
    vm.mem_protect(BASE, rom_size, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    vm.mem_map(0x1AE0000, 0x40000)
    vm.mem_map(I, 0x41000)

    def reg(r):
        return vm.reg_read(r)

    def get(addr, n=4):
        return int.from_bytes(vm.mem_read(addr, n), 'little')

    def put(addr, value, n=4):
        vm.mem_write(addr, value.to_bytes(n, 'little'))

    def ret(value=None):
        if value is not None:
            vm.reg_write(R0, value)
        vm.reg_write(PC, reg(LR))

    events, jobs = deque(), deque()
    trace, accesses, skipped = [], [], []
    stopped = None

    def observe(_, access, addr, size, value, __):
        if any(addr < start + width and start < addr + size
               for start, width in [(I, 4), (T + 0x220, 4),
                                    *((T + off, width) for off, width, _ in COLORS)]):
            accesses.append((reg(PC), access, addr, size, value))

    def on_code(_, addr, size, __):
        nonlocal stopped
        r0, r1, r2, r3 = (reg(r) for r in (R0, R1, R2, R3))
        if addr == RETURN:
            stopped = addr
            vm.emu_stop()
        elif addr == 0x566464:
            event = get(r1 + 8), r2
            trace.append(('event', r0, *event, get(r2)))
            events.append(event)
            ret(1)
        elif addr in (0xBAA930, 0xBAA822):
            trace.append(('remove' if addr == 0xBAA930 else 'admit', r0, r1, get(r1)))
            ret(1)
        elif addr == 0xBA2568:
            trace.append(('worker-enqueue', r0, get(r0), get(r0 + 0x14)))
            jobs.append(r0)
            ret()
        elif addr == 0x4D81F0:
            trace.append(('develop-request', reg(LR) & ~1, r0, r1))
            stopped = addr
            vm.emu_stop()
        elif addr in STUBS:
            label, value = STUBS[addr]
            skipped.append(label)
            if addr == 0x4F9118:
                vm.mem_write(r2, bytes(12))
                vm.mem_write(r3, bytes(16))
            ret(0xFFFFFFFF if addr == 0x4C203C and fail_alloc else value)
        else:
            if not any(start <= addr and addr + size <= end for start, end, _ in CODE):
                raise RuntimeError(f'unexpected CP instruction {addr:#x}, LR={reg(LR):#x}')
            if addr == 0x4C7A88:
                trace.append(('selector', r1, r2))
            elif addr == 0x4BBDA6:
                trace.append(('dispatch', r0, r1, r2))
            elif addr in (0x4D8C48, 0x4D7FF4):
                trace.append(('task-load', addr - 2, r0, reg(R4)))
            elif addr == 0x4BBDA8:
                trace.append(('callback-return', r0))
                # For the injected allocation failure, stop before worker cleanup.
                stopped = addr
                vm.emu_stop()

    vm.hook_add(uc.UC_HOOK_CODE, on_code)
    vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, observe)

    def run(start, regs=(), end=RETURN):
        nonlocal stopped
        stopped = None
        vm.reg_write(STACK, SP)
        vm.reg_write(LR, RETURN | 1)
        for r, v in regs:
            vm.reg_write(r, v)
        vm.emu_start(start | 1, end if end == 0xBAEB7A else RETURN + 2, count=12000)
        assert stopped == end or reg(PC) == end, (hex(start), hex(reg(PC)), stopped)

    # Hook-only targets need executable pages, even when past the file mapping.
    for page in sorted({a & ~0xFFF for a in set(STUBS) | BOUNDARIES
                        if not BASE <= a < BASE + rom_size and not I <= a < I + 0x41000}):
        vm.mem_map(page, 0x1000)

    run(0xBADA0E, end=0xBAEB7A)
    assert [get(TABLE + 20 * i + 8) for i in range(4)] == [
        0x4D0649, 0x4D06C9, 0x4D0749, 0x4D07F5]

    for off, width, value in COLORS:
        put(T + off, value, width)
    put(T + 0x220, 2)
    put(T + 0x228, 0x19)  # Native classifier's row-8 case without override.
    put(T + 0x5D18, mode_override)
    # Factory constructor input descriptor already represents PREPAREDEV.
    put(TEMPLATE + 0x14, 0xB)
    put(TEMPLATE + 0x40, 0xA)
    run(0x4BBA20, ((R0, OLD), (R1, TEMPLATE), (R2, T)))
    assert (reg(R0), get(I), get(I + 0x20)) == (I, T, 0xA)
    run(0x4D43CC, ((R0, I),))
    config, expected_row, callback = ((8, 3, 0x4D07F5) if mode_override == 0 else
                                      (11, 2, 0x4D0749))
    c = get(T + 0x5B94)
    assert (get(T + 0x5B90), c, get(c + 0x14)) == (
        config, get(0x13BFBF4 + 4 * config), expected_row)

    run(0x4D6680, ((R0, I),))
    assert reg(R0) == 3 and list(events) == [(0x4C77DD, I)]
    event_pc, event_image = events.popleft()
    run(event_pc, ((R0, event_image),))
    assert list(jobs) == [I]
    assert (get(I + 0x20), get(I + 0x27, 1), get(I + 0x14)) == (0xB, 0, callback)

    job = jobs.popleft()
    put(NODE + 8, job)
    # At this suffix R6 is the dequeued node and R8 the worker tick (-1).
    # The native LDR and BL supply the Image argument to the worker.
    run(0xBA2606, ((R6, NODE), (R8, 0xFFFFFFFF)),
        end=0x4BBDA8 if fail_alloc else 0x4D81F0)

    load_pc = 0x4D8C46 if expected_row == 3 else 0x4D7FF2
    result = (('callback-return', 2) if fail_alloc else
              ('develop-request', 0x4D8DDE if expected_row == 3 else 0x4D80B2,
               T, 0xEB if expected_row == 3 else 0x2B))
    assert trace == [
        ('event', 0x1AEEF88, 0x4C77DD, I, T),
        ('remove', 0x1AF3EA0, I, T),
        ('admit', 0x1AF3ED0, I, T),
        ('selector', I, 0xBAD213),
        ('worker-enqueue', I, T, callback),
        ('dispatch', I + 0xC, I, 0xBA7475),
        ('task-load', load_pc, I, T),
        result,
    ], trace
    writes = [(pc, value) for pc, access, addr, _, value in accesses
              if access == uc.UC_MEM_WRITE and addr == I]
    assert writes == [(0x4BBA4E, T)], writes
    assert any(pc == load_pc and access == uc.UC_MEM_READ and addr == I
               for pc, access, addr, _, _ in accesses)
    color_accesses = [entry for entry in accesses if any(
        entry[2] < T + off + width and T + off < entry[2] + entry[3]
        for off, width, _ in COLORS)]
    assert not color_accesses, color_accesses
    assert get(I) == T and get(T + 0x220) == 2
    assert all(get(T + off, width) == value for off, width, value in COLORS)
    outcome = 'allocation failure; no develop request' if fail_alloc else f'event {result[-1]:#x}'
    print(f'PASS cfg={config} DEV row={expected_row} callback={callback:#x} '
          f'I={I:#x} T={T:#x} read={load_pc:#x} index=2: {outcome}; color R/W=0/0')
    print('  stubbed: ' + ', '.join(dict.fromkeys(skipped)))


def main():
    raw = STOCK.read_bytes()
    if hashlib.sha256(raw).hexdigest() != STOCK_SHA:
        raise ValueError('expected the stock ILCE-9M3 4.00 CP image')
    for start, end, digest in (*CODE, *DATA):
        if hashlib.sha256(raw[start - BASE:end - BASE]).hexdigest() != digest:
            raise ValueError(f'stock bytes at {start:#x} do not match IDA')
    print('PASS stock SHA256 and IDA MCP slices')
    replay(raw, 0)
    replay(raw, 4)
    replay(raw, 0, fail_alloc=True)
    print('Boundary: PREPAREDEV completion; queue backends and earlier device work not replayed.')
    print('Stops before SetDevelopParam body or worker cleanup; no JPEG or rendered color verified.')


if __name__ == '__main__':
    main()

