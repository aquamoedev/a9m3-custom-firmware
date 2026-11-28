"""Replay the A9M3 4.00 EVF mode 2 Gamma consumer in RAM.

FactoryEvfMode2().consume(slot_a, slot_b, active_index) accepts two full
0xA94-byte slot snapshots in factory address order. Embedded pointers are
used as supplied, including cross-slot pointers. Returns None if the active
slot is not ready, otherwise the inline curve and the native output curve.

The handoff is the input to 0xB6EBE0: the fixture supplies the verified
callback registration, neutral gates, and a RAM buffer in place of the
consumer's destination. Execution ends at native return. It does not run a
display frame or model when the producer and consumer can interleave.
"""

from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct

import unicorn as uc
from unicorn import arm_const as arm

from factory_evf_rebuild import (
    ACTIVE, BASE, GAMMA, GAMMA_SIZE, META, META_SIZE, PAGE, READY, RECORD_SIZE,
    SLOTS, STOCK, STOCK_RECORD, STOCK_SHA, STRIDE, WIDTHS, Y_SIZE,
    FactoryEvfRebuild, record_bytes,
)


Y, DIVISIONS = 0x40C, 0x3DC  # relative to slot W
ENTRY, CALLBACK_SLOT = 0xB6EBE0, 0x0205E474
RAM, OUT = 0x04100000, 0x04200000
ARGS, CONTEXT, RETURN = RAM + 0x100, RAM + 0x200, RAM + 0xF00
OUT_Y0, OUT_Y_REST, OUT_DIVISIONS = 0xBC40, 0xBD00, 0xBC0C
READS = {0x7E5EB2: GAMMA + 0x0C, 0x7E5ED2: GAMMA + 0x10}
CONSUMER = (
    (ENTRY, 0xB6EC2A), (0xB70EDE, 0xB70F1E),
    (0xB70452, 0xB704A6), (0x7E5E82, 0x7E5EE6),
)
COPY = ((0x6750C0, 0x675178),)
REUSE, AFTER_READY = 0xB6E902, 0xB6E9A4
PUBLISH, AFTER_PUBLISH = 0xB6E9F0, 0xB6EA14


@dataclass(frozen=True)
class Curve:
    y: tuple[int, ...]
    divisions: tuple[int, ...]


@dataclass(frozen=True)
class Mode2Read:
    active_index: int
    inline: Curve
    output: Curve
    y_source: int
    divisions_source: int


def _curve(y, divisions):
    return Curve(struct.unpack('<129I', y), struct.unpack('<12I', divisions))


def _inline(slot):
    return _curve(slot[Y:Y + Y_SIZE], slot[DIVISIONS:DIVISIONS + 0x30])


class _VM:
    def __init__(self, stock, code, slots, active_index, observe=None):
        self.mu = mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        for page in {p for lo, hi in code for p in range(lo & -PAGE, hi, PAGE)}:
            mu.mem_map(page, PAGE)
            mu.mem_write(page, stock[page - BASE:page - BASE + PAGE])
            mu.mem_protect(page, PAGE, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        for base, size in ((0x02059000, 3 * PAGE), (0x0205E000, PAGE),
                           (0x01B76000, PAGE), (RAM, PAGE), (OUT, 0xC000)):
            mu.mem_map(base, size, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        for addr, data in zip(SLOTS, slots):
            mu.mem_write(addr, data)
        mu.mem_write(ACTIVE, bytes([active_index]))

        def trace(vm, pc, size, _):
            if not any(lo <= pc and pc + size <= hi for lo, hi in code):
                raise AssertionError(f'left audited EVF path at {pc:#x}')
            if observe is not None:
                observe(vm, pc)

        mu.hook_add(uc.UC_HOOK_CODE, trace)

    def read(self, addr, size):
        return bytes(self.mu.mem_read(addr, size))

    def word(self, addr, value):
        self.mu.mem_write(addr, struct.pack('<I', value))

    def run(self, start, end, arg=0):
        self.mu.reg_write(arm.UC_ARM_REG_SP, RAM + 0xFE0)
        self.mu.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        self.mu.reg_write(arm.UC_ARM_REG_R0, arg)
        self.mu.emu_start(start | 1, end, count=10000)
        if self.mu.reg_read(arm.UC_ARM_REG_PC) != end:
            raise AssertionError(f'native replay did not reach {end:#x}')


class FactoryEvfMode2:
    def __init__(self, stock=STOCK):
        self.path = Path(stock)
        self.stock = self.path.read_bytes()
        if hashlib.sha256(self.stock).hexdigest() != STOCK_SHA:
            raise ValueError('expected the original A9M3 4.00 CP image')

    def consume(self, slot_a, slot_b, active_index):
        """Run native mode 2; curve pointers must address the supplied slots."""
        slots = bytes(slot_a), bytes(slot_b)
        if active_index not in (0, 1) or any(len(slot) != STRIDE for slot in slots):
            raise ValueError('expected two 0xA94-byte slots and active index 0 or 1')
        active, snapshot = SLOTS[active_index], slots[active_index]
        sources = []

        def observe(mu, pc):
            if pc not in READS:
                return
            i = len(sources)
            # 0x7E5EA6 retains the pointer pair in R4. Read the word at the
            # same effective address as each impending original LDR.
            field = mu.reg_read(arm.UC_ARM_REG_R4) + (4 if pc == 0x7E5ED2 else 0)
            if i > 1 or field != active + READS[pc]:
                raise AssertionError('unexpected native pointer field')
            ptr = struct.unpack('<I', mu.mem_read(field, 4))[0]
            size = 0x30 if pc == 0x7E5ED2 else Y_SIZE
            if ptr % 4 or not any(w <= ptr and ptr + size <= w + STRIDE for w in SLOTS):
                raise ValueError(f'Gamma pointer {ptr:#x} does not address a supplied slot')
            sources.append(ptr)

        vm = _VM(self.stock, CONSUMER + COPY, slots, active_index, observe)
        vm.word(CALLBACK_SLOT, 0xB70453)
        vm.word(ARGS, CONTEXT)
        vm.word(CONTEXT + 0x124, OUT)  # consumer context selector +0x660 stays zero
        vm.run(ENTRY, RETURN, ARGS)
        if not snapshot[READY]:
            if sources:
                raise AssertionError('consumer read a Gamma pointer before ready')
            return None
        if len(sources) != 2:
            raise AssertionError('ready mode 2 did not execute both native pointer loads')
        output = _curve(vm.read(OUT + OUT_Y0, 4) + vm.read(OUT + OUT_Y_REST, Y_SIZE - 4),
                        vm.read(OUT + OUT_DIVISIONS, 0x30))
        return Mode2Read(active_index, _inline(snapshot), output, *sources)

    def reuse_example(self):
        """Return the observed B read after native A→B reuse and an unpublished A rebuild."""
        factory = FactoryEvfRebuild(self.path)
        start = STOCK_RECORD - BASE
        original = self.stock[start:start + RECORD_SIZE]
        alpha, alpha_meta = factory.rebuild(active_bank=1)
        # A second valid record with distinguishable Y and segment divisions;
        # it needs no locally generated look data.
        exponents = list(original[Y_SIZE:Y_SIZE + 12])
        i, j = next((i, j) for i, x in enumerate(exponents)
                    for j, y in enumerate(exponents)
                    if x != y and (WIDTHS[i] >> y) and (WIDTHS[j] >> x))
        exponents[i], exponents[j] = exponents[j], exponents[i]
        ys = struct.unpack_from('<129I', original)
        changed = (struct.pack('<129I', *(y // 2 for y in ys)) + bytes(exponents)
                   + original[Y_SIZE + 12:])
        beta, beta_meta = factory.rebuild(record_bytes(changed), active_bank=1)

        def put(slot, work, companion, ready):
            slot[GAMMA:GAMMA + GAMMA_SIZE] = work.raw
            slot[META:META + META_SIZE] = companion.raw
            slot[READY] = ready

        a = bytearray(STRIDE)
        put(a, alpha, alpha_meta, 1)
        code = ((REUSE, AFTER_READY), (PUBLISH, AFTER_PUBLISH)) + COPY
        vm = _VM(self.stock, code, (bytes(a), bytes(STRIDE)), 0)
        vm.run(REUSE, AFTER_READY)
        b = vm.read(SLOTS[1], STRIDE)
        if (b[READY] != 1 or vm.read(ACTIVE, 1) != b'\0'
                or b[GAMMA:GAMMA + GAMMA_SIZE] != alpha.raw
                or b[META:META + META_SIZE] != alpha_meta.raw):
            raise AssertionError('native reuse did not copy both blocks before publication')
        vm.mu.mem_write(ARGS, b'\1')
        vm.run(PUBLISH, AFTER_PUBLISH, ARGS)  # stop after index store, before notify callback
        active = vm.read(ACTIVE, 1)[0]
        before = self.consume(a, b, active)
        if active != 1 or before is None or before.output != before.inline:
            raise AssertionError('native reuse did not publish the original curve in B')
        # Transfer the separately emulated pre-ready Gamma callback output to A;
        # no publish of A, and no model of the scheduler between these calls.
        put(a, beta, beta_meta, 0)
        after = self.consume(a, b, active)
        if (after is None or after.inline != before.inline or after.output != _inline(a)
                or after.inline.y == after.output.y
                or after.inline.divisions == after.output.divisions
                or (after.y_source, after.divisions_source) != (SLOTS[0] + Y, SLOTS[0] + DIVISIONS)):
            raise AssertionError('expected B inline curve to differ from the native read of A')
        return after


def main():
    result = FactoryEvfMode2().reuse_example()
    index = next(i for i, (a, b) in enumerate(zip(result.inline.y, result.output.y)) if a != b)
    print(f'PASS: active={result.active_index}; Y[{index}] B inline={result.inline.y[index]}, '
          f'native={result.output.y[index]} from A @{result.y_source:#010x}')
    print(f'B inline divisions={result.inline.divisions}; '
          f'native={result.output.divisions} from A @{result.divisions_source:#010x}')


if __name__ == '__main__':
    main()
