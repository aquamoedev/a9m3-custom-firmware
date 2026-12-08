"""A9M3 4.00 CP capture publication replay; all state is synthetic RAM.

Execute the stock new/refresh wrappers, snapshot stores, aligned ARM copy,
normal release, and queue push/pop. Supply the already-issued CP capture ID
as the wrapper argument. No AP packet or sequence participates. This is a
single-threaded instruction trace, not a claim that a concurrent observer can
reach the intermediate state or that this scratch object is safe to poll.
"""

import argparse
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct

import unicorn as uc
from unicorn import arm_const as arm


STOCK = (Path(__file__).resolve().parents[2] / 'unpacked/a9m3_fw/firmware.tar_unpacked'
         / '0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin')
STOCK_SHA = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
BASE, PAGE = 0x108000, 0x1000
SOURCE, SNAPSHOT = 0x016B7BC8, 0x017B8320
PAYLOAD, PAYLOAD_BYTES = SNAPSHOT + 0x28, 0xEF4
COMPANION = SNAPSHOT + 0xF20
QUEUE_BYTES = 0x1C
STACK, STOP, QUEUE, RECORD, OUTPUT, CONFIG = (
    0x04100000, 0x04101000, 0x04102000, 0x04103000, 0x04104000, 0x04105000,
)
CREATE, REFRESH, RELEASE = 0xBBB5C0, 0xBBB654, 0xBA76F8
BEFORE_COPY, AFTER_COPY = 0xBA77C4, 0xBA77C8

# End-exclusive ranges hashed directly from the already-open CP IDA database.
SLICES = (
    (0x511BDA, 0x511BF0, 'e3e882dc15f702f52bee2a86d431252f6a8eb4ad1c5f223265de358836c710e4'),
    (0xBBB5C0, 0xBBB650, 'a44eb132989c6489a28788eca35a6f50f90f283ac1e18440b9f15eb1f5db7cbf'),
    (0xBBB654, 0xBBB67A, 'cb0cb48717402d639af05d643986b263946eea69a4539b86b42625814ae7f35c'),
    (0x95B31A, 0x95B324, 'aa9d03f5770a5bd536442e87d6001e674c9ea691e13697215ebfab8416b032aa'),
    (0x6750C0, 0x675178, '89160707d40aeed2080117186e1529bda23b0aef9565e9cf6ab780226c91d383'),
    (0xBA7574, 0xBA75EC, '507f64226de2c2474141e51c146c778a676329e018b9766a1f6b717d02ccac62'),
    (0xBA7782, 0xBA7852, '1c75c4fcf723269c8766353b949022f81e9230305abc743c42433f160e1b4364'),
    (0xBA788C, 0xBA78BE, '2ec3719c35bee9d3f3f76cb6a6808ce7ced88f4d1a23cfac75e95aaaeb9ea696'),
    (0xBA76F8, 0xBA7754, '858e46900750091b20d0fa08a50639568df97e23d08635d802c592abd4b25742'),
    (0xBB9886, 0xBB98DA, 'f97402adf9acc79aa88fe5195400843de0da840c46934f7059f74b2da19ac6a1'),
    (0xBB98DA, 0xBB9938, '9778deac252fa56ad0f76e3992397c9a4925276ae4c32d0156b6bd263a4ba3bd'),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Capture:
    capture_id: int
    state: int
    payload: bytes
    companion: int

    @property
    def payload_sha256(self):
        return sha(self.payload)


@dataclass(frozen=True)
class Publication:
    before_copy: Capture
    after_copy: Capture
    published: Capture


class FactoryCapturePublication:
    """stage(payload), then publish(capture_id); no settings decoder runs.

    BC8008 returns fixture config; BA7852 returns the fixture companion input
    (0 or 1). BD1812/BD1A5C return zero without evaluating their native
    predicates; BBA8D8 notifications return without delivery. The wrapper and
    its stores still run. Capture-ID allocation, dispatch/scheduler, state-2
    release, empty dequeue, non-aligned copy and task/ISP work are out of scope.
    Any execution outside the verified ranges and these handoffs fails.
    """

    def __init__(self, stock=STOCK):
        raw = Path(stock).read_bytes()
        if sha(raw) != STOCK_SHA:
            raise ValueError('A9M3 4.00 CP image SHA-256 mismatch')
        self.vm = vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        self.pages = set()
        for a, b, digest in SLICES:
            data = raw[a - BASE:b - BASE]
            if sha(data) != digest:
                raise ValueError(f'CP slice at {a:#x} does not match IDA SHA-256')
            self._map(a, b - a)
            vm.mem_write(a, data)
        for a, n in ((SOURCE, PAYLOAD_BYTES), (SNAPSHOT, 0xF30),
                     (STACK, PAGE), (STOP, PAGE), (QUEUE, PAGE), (RECORD, PAGE),
                     (OUTPUT, PAGE), (CONFIG, PAGE)):
            self._map(a, n)
        self.handoffs = {0xBC8008: CONFIG, 0xBA7852: 0, 0xBD1812: 0,
                         0xBD1A5C: 0, 0xBBA8D8: 0}
        for a in self.handoffs:
            self._map(a, 2)
            vm.mem_write(a, b'\x70\x47')  # BX LR; result supplied by the hook.
        vm.mem_write(CONFIG + 0x10, struct.pack('<I', CONFIG + 0x200))
        vm.mem_write(CONFIG + 0x1C, struct.pack('<I', CONFIG + 0x400))
        self.trace = {}
        vm.hook_add(uc.UC_HOOK_CODE, self._instruction)

    def _map(self, addr, size):
        for page in range(addr & -PAGE, (addr + size + PAGE - 1) & -PAGE, PAGE):
            if page not in self.pages:
                self.vm.mem_map(page, PAGE)
                self.pages.add(page)

    def _read(self, addr, size):
        return bytes(self.vm.mem_read(addr, size))

    def _instruction(self, vm, addr, size, _):
        if addr in self.handoffs:
            vm.reg_write(arm.UC_ARM_REG_R0, self.handoffs[addr])
            return
        if not any(a <= addr and addr + size <= b for a, b, _ in SLICES):
            raise RuntimeError(f'unexpected CP instruction at {addr:#x}')
        if addr in (BEFORE_COPY, AFTER_COPY):
            if addr == BEFORE_COPY:
                regs = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2)
                if tuple(vm.reg_read(r) for r in regs) != (PAYLOAD, SOURCE, PAYLOAD_BYTES):
                    raise RuntimeError('unexpected factory copy arguments')
            self.trace[addr] = self.capture()

    def _run(self, entry, *args):
        vm = self.vm
        vm.reg_write(arm.UC_ARM_REG_SP, STACK + PAGE - 0x20)
        vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        regs = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)
        for reg, arg in zip(regs, args + (0,) * (len(regs) - len(args)), strict=True):
            vm.reg_write(reg, arg)
        vm.emu_start(entry | 1, STOP, count=8192)
        if vm.reg_read(arm.UC_ARM_REG_PC) != STOP:
            raise RuntimeError(f'CP slice {entry:#x} did not return')
        return vm.reg_read(arm.UC_ARM_REG_R0)

    def capture(self):
        """Read the actual simulated bytes, including stale data if state == 0."""
        capture_id, state = struct.unpack('<II', self._read(SNAPSHOT, 8))
        return Capture(capture_id, state, self._read(PAYLOAD, PAYLOAD_BYTES),
                       self._read(COMPANION, 1)[0])

    def stage(self, payload):
        """Replace the mutable CP source, imposing no relation to an AP packet."""
        if len(payload) != PAYLOAD_BYTES:
            raise ValueError('expected exactly 0xEF4 source bytes')
        self.vm.mem_write(SOURCE, bytes(payload))

    def publish(self, capture_id, *, companion=0):
        if self.capture().state != 0:
            raise ValueError('new snapshot replay requires idle state')
        self.trace.clear()
        self._set_companion(companion)
        self._run(CREATE, 0, capture_id, 0, 0)
        return Publication(self.trace[BEFORE_COPY], self.trace[AFTER_COPY], self.capture())

    def _set_companion(self, value):
        if value not in (0, 1):
            raise ValueError('BA7852 fixture result must be 0 or 1')
        self.handoffs[0xBA7852] = value

    def refresh(self, capture_id, *, companion):
        self._require_active(capture_id)
        self._set_companion(companion)
        self._run(REFRESH, 0, capture_id)
        return self.capture()

    def release(self, capture_id):
        self._require_active(capture_id)
        self._run(RELEASE, capture_id)
        return self.capture()

    def _require_active(self, capture_id):
        current = self.capture()
        if current.state != 1 or current.capture_id != capture_id:
            raise ValueError('fixture requires the matching state-1 snapshot')

    def enqueue(self, record):
        if len(record) != QUEUE_BYTES:
            raise ValueError('expected exactly 0x1C request descriptor bytes')
        self.vm.mem_write(RECORD, bytes(record))
        return self._run(0xBB9886, QUEUE, RECORD) == 0

    def dequeue(self):
        read, write = struct.unpack('<II', self._read(QUEUE + 0x234, 8))
        if read == write:
            raise ValueError('empty dequeue is outside this replay')
        self._run(0xBB98DA, OUTPUT, QUEUE)
        return self._read(OUTPUT, QUEUE_BYTES)

    def mode_copy(self, condition, sixth):
        """Supply the mode caller's upstream results; execute its call and copy."""
        old = self.capture()
        assert old.state == 1 and 0 <= condition <= 255
        self.trace.clear()
        sp = STACK + PAGE - 0x40
        for reg, value in ((arm.UC_ARM_REG_SP, sp), (arm.UC_ARM_REG_R4, old.capture_id),
                           (arm.UC_ARM_REG_R9, SOURCE), (arm.UC_ARM_REG_R11, 0),
                           (arm.UC_ARM_REG_R0, sixth), (arm.UC_ARM_REG_R6, condition)):
            self.vm.reg_write(reg, value)
        regs = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)
        calls = []
        def entry(vm, addr, size, _):
            calls.append(tuple(vm.reg_read(r) for r in regs) +
                         struct.unpack('<II', self._read(vm.reg_read(arm.UC_ARM_REG_SP), 8)))
        hook = self.vm.hook_add(uc.UC_HOOK_CODE, entry, begin=0xBA7782, end=0xBA7782)
        try:
            self.vm.emu_start(0x511BDB, 0x511BF0, count=8192)
        finally:
            self.vm.hook_del(hook)
        assert calls == [(old.capture_id, SOURCE, int(bool(condition)), 0, 0, sixth)]
        assert self.vm.reg_read(arm.UC_ARM_REG_PC) == 0x511BF0
        assert self.trace[BEFORE_COPY].payload == old.payload
        assert self.trace[AFTER_COPY].payload == self._read(SOURCE, PAYLOAD_BYTES)
        assert self._read(SNAPSHOT + 0xF28, 4) == struct.pack('<I', sixth)
        return self.capture()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', type=Path, default=STOCK)
    vm = FactoryCapturePublication(parser.parse_args().stock)
    a = bytes((i * 13 + 0x21) & 0xff for i in range(PAYLOAD_BYTES))
    b = bytes((i * 13 + 0x9d) & 0xff for i in range(PAYLOAD_BYTES))
    a_id, b_id = 0x10203040, 0x10203041
    vm.stage(a)
    first = vm.publish(a_id)
    assert first.published == Capture(a_id, 1, a, 0)

    vm.stage(b)
    assert vm.refresh(a_id, companion=1) == Capture(a_id, 1, a, 1)
    assert vm.release(a_id) == Capture(a_id, 0, a, 1)
    assert vm.capture() == Capture(a_id, 0, a, 1)

    # Queue descriptor B while source A is present, then change the source.
    # Byte sentinels outside the descriptor detect a wider queue/out copy.
    record = struct.pack('<7I', 0x100, b_id, 1, 2, 3, 4, 5)
    guard = b'\xaa\xbb\xcc\xdd'
    vm.stage(a)
    vm.vm.mem_write(QUEUE, guard + bytes(QUEUE_BYTES) + guard)
    vm.vm.mem_write(OUTPUT - 4, guard + bytes(QUEUE_BYTES) + guard)
    assert vm.enqueue(record)
    assert vm._read(QUEUE, 8 + QUEUE_BYTES) == guard + record + guard
    vm.vm.mem_write(RECORD, bytes(QUEUE_BYTES))
    vm.stage(b)
    dequeued = vm.dequeue()
    assert dequeued == record
    assert vm._read(OUTPUT - 4, 8 + QUEUE_BYTES) == guard + record + guard

    # The harness explicitly hands the dequeued capture ID to the wrapper.
    # No factory queue dispatcher is being simulated.
    second = vm.publish(struct.unpack_from('<I', dequeued, 4)[0], companion=1)
    assert second.before_copy == Capture(b_id, 1, a, 0)
    assert second.after_copy == Capture(b_id, 1, b, 0)
    assert second.published == Capture(b_id, 1, b, 1)
    print(f'[PASS] CP SHA-256 {STOCK_SHA}; all {len(SLICES)} IDA slice hashes match')
    for label, capture in (('B before copy', second.before_copy),
                           ('B after copy', second.after_copy)):
        print(f'[PASS] {label}: capture_id={capture.capture_id:#010x} '
              f'payload_sha256={capture.payload_sha256}')
    print('[PASS] Same-ID companion update, stale bytes after release, 0x1C queue copy')
    for condition in (0, 2):
        vm.stage(a)
        assert vm.mode_copy(condition, 0x3235119) == Capture(b_id, 1, a, int(bool(condition)))
        vm.stage(b)
        assert vm.mode_copy(condition, 0x3235119) == Capture(b_id, 1, b, int(bool(condition)))
    print('[PASS] Mode caller replaces the complete active snapshot under one ID; '
          'zero/nonzero condition changes the companion, not the copy.')


if __name__ == '__main__':
    main()
