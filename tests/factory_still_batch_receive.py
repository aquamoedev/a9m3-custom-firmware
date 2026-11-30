"""Replay the A9M3 4.00 CP receipt of one complete AP still settings batch.

FactoryStillBatchReceive().receive(packet, on_other=None) accepts the exact
0xA50 bytes at AP 0x33276D8 (X1, X2), without a transport envelope. The VM
starts at CP 0x38E2AC with a test-supplied ordinary dispatch context (R1=0),
uses the factory 0x4063 table entry, and stops at 0x38E3B8 before outer
post-processing. It executes the serial batch and command dispatchers and
the nine color handlers. Other handlers are handed off at 0x38E286, then
resumed as if they returned success, without performing any of their effects.
The same RAM settings object receives all nine writes. No task or ISP runs.
"""

import argparse
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct

import unicorn as uc
from unicorn import arm_const as arm


ROOT = Path(__file__).resolve().parents[1]
STOCK = (ROOT.parent / 'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image'
         / 'dev/nflasha8_unpacked/cpapp-b.bin')
STOCK_SHA = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
BASE, PAGE = 0x108000, 0x1000
PACKET, STACK, PACKET_SIZE = 0x04100000, 0x04101000, 0xA50
ENTRY, STOP = 0x38E2AC, 0x38E3B8
OUTER_CALL, OUTER_HANDLER, BATCH = 0x38E3B6, 0x38E10C, 0x95A11A
DISPATCH, HANDOFF = 0x38E210, 0x38E286
OUTER_COMMAND = 0x4063
COMMAND_TABLE, OUTER_FLAGS = 0x13A94B4, 0x1011DEC + (OUTER_COMMAND - 0x4000) * 8
SETTINGS, COUNT = 0x016B7BC8, 0xEEC

# name, dispatcher-selected command, record offset, handler entry, end,
# destination offset from SETTINGS, store size (in native dispatch order).
COLORS = (
    ('style',           0x402F, 0x1C0, 0x38749C, 0x3874CC, 0xAEC, 4),
    ('contrast',        0x4030, 0x1CC, 0x3874E4, 0x387516, 0xAF0, 1),
    ('saturation',      0x4031, 0x1D8, 0x387530, 0x387562, 0xAF4, 1),
    ('sharpness',       0x4032, 0x1E4, 0x38757C, 0x3875AE, 0xE62, 1),
    ('highlights',      0x40F3, 0x6DC, 0x3875C8, 0x3875FA, 0xAF2, 1),
    ('shadows',         0x40F4, 0x6E8, 0x387614, 0x387646, 0xAF1, 1),
    ('fade',            0x40F5, 0x6F4, 0x38765C, 0x38768E, 0xAF3, 1),
    ('sharpness_range', 0x40F6, 0x700, 0x3876A4, 0x3876D6, 0xE63, 1),
    ('clarity',         0x40F7, 0x70C, 0x3876F0, 0x387722, 0xE64, 1),
)
BY_COMMAND = {color[1]: color for color in COLORS}
CODE = ((ENTRY, STOP), (OUTER_HANDLER, 0x38E18A), (BATCH, 0x95AA54),
        (DISPATCH, HANDOFF + 2)) + tuple((row[3], row[4]) for row in COLORS)


@dataclass(frozen=True)
class BatchRecord:
    command: int  # Selected by native batch call, not by this embedded header.
    packet_offset: int
    call_site: int
    handler: int  # Thumb VA, without the state bit.
    header: bytes

    @property
    def embedded_command(self):
        return struct.unpack_from('<H', self.header, 2)[0]

    @property
    def sequence(self):
        return struct.unpack_from('<I', self.header, 4)[0]


@dataclass(frozen=True)
class ColorWrite:
    name: str
    record: BatchRecord
    instruction: int
    address: int
    stored: bytes

    @property
    def value(self):
        return int.from_bytes(self.stored, 'little', signed=len(self.stored) == 1)


@dataclass(frozen=True)
class BatchReceive:
    outer_sequence: int
    writes: tuple[ColorWrite, ...]
    handed_off: tuple[BatchRecord, ...]
    dispatch_order: tuple[BatchRecord, ...]
    batch_count: int  # Native counter in fresh simulated settings, not a sequence.
    settings_payload: bytes  # CP mutable source for its later capture snapshot


def _pages(lo, hi):
    return set(range(lo & -PAGE, hi, PAGE))


class FactoryStillBatchReceive:
    def __init__(self, stock=STOCK):
        self.stock = Path(stock).read_bytes()
        if hashlib.sha256(self.stock).hexdigest() != STOCK_SHA:
            raise ValueError('expected the original A9M3 4.00 CP image')

    def receive(self, packet, *, on_other=None, on_packet_read=None):
        """Optional observers: skipped calls; executed CPU reads (PC, relative offset, size)."""
        packet = bytes(packet)
        if (len(packet) != PACKET_SIZE or packet[0] != 5
                or struct.unpack_from('<H', packet, 2)[0] != OUTER_COMMAND):
            raise ValueError('expected a complete 0xA50-byte AP type 5 / 0x4063 batch')
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        code = set().union(*(_pages(lo, hi) for lo, hi in CODE))
        tables = (_pages(COMMAND_TABLE, COMMAND_TABLE + 0x166 * 0x14)
                  | _pages(OUTER_FLAGS, OUTER_FLAGS + 8))
        for page in code | tables:
            mu.mem_map(page, PAGE)
            mu.mem_write(page, self.stock[page - BASE:page - BASE + PAGE])
            mu.mem_protect(page, PAGE, uc.UC_PROT_READ | (uc.UC_PROT_EXEC if page in code else 0))
        for page, size in ((SETTINGS & -PAGE, 2 * PAGE), (0x01B03000, PAGE),
                           (0x0190A000, PAGE), (PACKET, PAGE), (STACK, PAGE)):
            mu.mem_map(page, size, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        mu.mem_write(PACKET, packet)
        mu.mem_protect(PACKET, PAGE, uc.UC_PROT_READ)

        reg = mu.reg_read
        dispatched, handed_off, writes = [], [], []
        pending = None

        def trace(vm, pc, size, _):
            nonlocal pending
            if not any(lo <= pc and pc + size <= hi for lo, hi in CODE):
                raise AssertionError(f'left audited CP batch path at {pc:#x}')
            if pc == OUTER_CALL:
                if (reg(arm.UC_ARM_REG_R0), reg(arm.UC_ARM_REG_R1)) != (PACKET, OUTER_HANDLER | 1):
                    raise AssertionError('wrong native outer handler or batch pointer')
            if pc == BATCH and reg(arm.UC_ARM_REG_R0) != PACKET:
                raise AssertionError('batch pointer changed before serial dispatch')
            if pc == DISPATCH:
                command, ptr = reg(arm.UC_ARM_REG_R0), reg(arm.UC_ARM_REG_R1)
                call_site = (reg(arm.UC_ARM_REG_LR) & ~1) - 4
                if not (BATCH <= call_site < 0x95AA54 and PACKET <= ptr <= PACKET + PACKET_SIZE - 8):
                    raise AssertionError('dispatch did not use a subrecord of this batch')
                pending = command, ptr, call_site
            if pc != HANDOFF:
                return
            command, ptr, call_site = pending
            handler = reg(arm.UC_ARM_REG_R1)
            if reg(arm.UC_ARM_REG_R0) != ptr or not handler & 1:
                raise AssertionError('unexpected native subrecord handoff')
            record = BatchRecord(command, ptr - PACKET, call_site, handler & ~1,
                                 bytes(vm.mem_read(ptr, 8)))
            dispatched.append(record)
            if command in BY_COMMAND:
                spec = BY_COMMAND[command]
                if (record.packet_offset, record.handler) != spec[2:4]:
                    raise AssertionError('unexpected native color record offset or handler')
                return  # Execute the native BX and color handler.
            handed_off.append(record)
            if on_other is not None:
                on_other(record)
            vm.reg_write(arm.UC_ARM_REG_R0, 1)  # fixture return, no other effects
            vm.reg_write(arm.UC_ARM_REG_PC, reg(arm.UC_ARM_REG_LR))

        def observe_store(vm, _access, addr, size, value, _):
            pc = reg(arm.UC_ARM_REG_PC)
            if (pc, addr, size) == (0x38E130, SETTINGS + COUNT, 4):
                return
            record = dispatched[-1]
            name, _, _, start, end, offset, width = BY_COMMAND[record.command]
            if not (start <= pc < end and (addr, size) == (SETTINGS + offset, width)):
                raise AssertionError(f'unexpected native settings store at {pc:#x}')
            writes.append(ColorWrite(name, record, pc, addr, value.to_bytes(size, 'little')))

        if on_packet_read is not None:
            def observe_read(vm, _access, address, size, _value, _user):
                on_packet_read(reg(arm.UC_ARM_REG_PC), address-PACKET, size)
            mu.hook_add(uc.UC_HOOK_MEM_READ, observe_read, begin=PACKET, end=PACKET+PACKET_SIZE-1)
        mu.hook_add(uc.UC_HOOK_CODE, trace)
        mu.hook_add(uc.UC_HOOK_MEM_WRITE, observe_store, begin=SETTINGS, end=SETTINGS + 0xFFF)
        mu.reg_write(arm.UC_ARM_REG_R0, PACKET)
        mu.reg_write(arm.UC_ARM_REG_R1, 0)  # ordinary, non-special context fixture
        mu.reg_write(arm.UC_ARM_REG_SP, STACK + 0xFE0)
        mu.emu_start(ENTRY | 1, STOP, count=400000)
        count = struct.unpack('<I', mu.mem_read(SETTINGS + COUNT, 4))[0]
        if (reg(arm.UC_ARM_REG_PC) != STOP or reg(arm.UC_ARM_REG_R0) != 1 or count != 1
                or len(dispatched) != 196 or len(handed_off) != 187
                or tuple(w.record.command for w in writes) != tuple(c[1] for c in COLORS)):
            raise AssertionError('did not complete the expected native color dispatch')
        for w in writes:
            expected = packet[w.record.packet_offset + 8:w.record.packet_offset + 9]
            if (w.stored != expected.ljust(len(w.stored), b'\0')
                    or bytes(mu.mem_read(w.address, len(w.stored))) != w.stored):
                raise AssertionError('native settings write or readback differs from the payload')
        return BatchReceive(struct.unpack_from('<I', packet, 4)[0], tuple(writes),
                            tuple(handed_off), tuple(dispatched), count,
                            bytes(mu.mem_read(SETTINGS,0xef4)))


def _example_packet():
    packet = bytearray(PACKET_SIZE)
    struct.pack_into('<BBHI', packet, 0, 5, 0, OUTER_COMMAND, 0x173A5725)
    for row, value in zip(COLORS, (0, -3, 5, 4, -9, 9, 2, 3, 1)):
        struct.pack_into('<BBHIb', packet, row[2], 5, 0, row[1], 0, value)
    return bytes(packet)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--packet', type=Path, help='complete raw AP batch; defaults to a synthetic example')
    parser.add_argument('--stock', type=Path, default=STOCK, help='original 4.00 CP image')
    args = parser.parse_args()
    packet = args.packet.read_bytes() if args.packet else _example_packet()
    result = FactoryStillBatchReceive(args.stock).receive(packet)
    print(f'PASS: outer sequence={result.outer_sequence:#010x}; '
          f'{len(result.writes)} native writes, {len(result.handed_off)} handoffs')
    for w in result.writes:
        r = w.record
        print(f'{r.command:#06x} packet+{r.packet_offset:#05x} seq={r.sequence:#010x} '
              f'{w.name}={w.value} settings+{w.address - SETTINGS:#05x} @ {w.instruction:#08x}')


if __name__ == '__main__':
    main()
