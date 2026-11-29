"""Bounded A9M3 4.00 ordinary-still AP source replay.

Runs only the audited source copies, argument setup and builder read. The
caller supplies a constructed outer object; skipped settings can be seeded.
No native send, full constructor, logging, or hardware is emulated.
"""

import argparse
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn import arm64_const as arm


STOCK_AP = (Path(__file__).resolve().parents[2]
            / 'unpacked/a9m3_fw/firmware.tar_unpacked'
            / '0700_part_image/dev/nflasha15_unpacked/lib/appFw.so')
AP_SHA256 = '81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d'
OUTER_SIZE, SETTINGS_SIZE = 0x109A0, 0xD88
GATE, LOOK = 0xF54C, 0xFA2C
OTHER_WORD = 0x1054C
LOOK_IN_SETTINGS, OTHER_IN_SETTINGS, LATER_IN_SETTINGS = 0xF0, 0x9C8, 0x1C
CALL, BUILDER, SEND = 0x31C9590, 0x3325BF0, 0x33276D8
_EARLY_MODEL_WORD = 0x7B8EA80  # returned by 0x284FC9C
_GATE_MODEL_WORD = 0x7C0EC20  # returned by 0x28770FC

_OUTER, _STACK, _SP = 0x10000000, 0x10020000, 0x10024000
_CODE = (
    (0x284FC9C, 0x284FCB0), (0x28770FC, 0x2877110),
    (0x306A2CC, 0x306A2D8), (0x306C12C, 0x306C138),
    (0x306C198, 0x306C1A4),
    (0x31C771C, 0x31C7768), (0x31C7824, 0x31C7828), (0x31C7FEC, 0x31C7FFC),
    (0x31C8084, 0x31C8088), (0x31C85A8, 0x31C85B0),
    (0x31C9588, 0x31C9594), (0x31C965C, 0x31C9664),
    (0x32C79AC, 0x32C79C8), (0x32C79CC, 0x32C79D8),
    (BUILDER, 0x3325C2C), (0x3326A3C, 0x3326A44), (0x33276BC, SEND),
)


@dataclass(frozen=True)
class StillSource:
    settings: bytes
    look_pair: tuple[int, int]       # actual builder W0/W1 at 0x3326A44
    outer_gate_at_call: int          # sampled from X21 by the harness, not passed in settings
    later_short_settings_word: int  # copy after return, for the 0x31C96E0 call
    send_command: int
    send_size: int

    @property
    def excludes_forced_zero(self) -> bool:
        """Exclude 0x306C3DC if the supplied outer gate is its constructor snapshot."""
        return self.outer_gate_at_call != 1


class FactoryStillSourceOrigin:
    """Reusable loader for both profiles; the local stock ELF is checked once."""

    def __init__(self, stock: Path = STOCK_AP):
        self.slices = {}
        with Path(stock).open('rb') as source:
            if hashlib.file_digest(source, 'sha256').hexdigest() != AP_SHA256:
                raise ValueError('stock AP SHA-256 mismatch')
            source.seek(0)
            elf = ELFFile(source)
            for start, stop in _CODE:
                size = stop - start
                off, = elf.address_offsets(start, size)
                source.seek(off)
                blob = source.read(size)
                if len(blob) != size:
                    raise ValueError(f'short AP read at {start:#x}')
                self.slices[start] = blob

    def _machine(self):
        vm = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        pages = {addr & ~0xFFF for start, stop in _CODE for addr in range(start, stop, 4)}
        for page in sorted(pages):
            vm.mem_map(page, 0x1000)
        for start, code in self.slices.items():
            vm.mem_write(start, code)
        vm.mem_map(_OUTER, 0x11000)
        vm.mem_map(_STACK, 0x4000)

        def guard(_vm, pc, size, _data):
            if not any(start <= pc and pc + size <= stop for start, stop in _CODE):
                raise AssertionError(f'left audited instructions at {pc:#x}')

        vm.hook_add(UC_HOOK_CODE, guard)
        return vm

    @staticmethod
    def _run(vm, start, stop):
        vm.emu_start(start, stop, count=96)
        if vm.reg_read(arm.UC_ARM64_REG_PC) != stop:
            raise AssertionError(f'{start:#x} did not reach {stop:#x}')

    def sample_constructor_gate(self, native_value: int, *, initial_value: int = 0) -> tuple[int, int]:
        """Replay both constructor writes; return (final gate, branch PC)."""
        vm = self._machine()
        for addr, value in ((_EARLY_MODEL_WORD, initial_value), (_GATE_MODEL_WORD, native_value)):
            vm.mem_map(addr & ~0xFFF, 0x1000)
            vm.mem_write(addr, struct.pack('<I', value))
        # Unicorn may translate the landing page before the step limit stops it.
        vm.mem_map(0x306D000, 0x1000)
        vm.reg_write(arm.UC_ARM64_REG_X19, _OUTER + 0xF000)
        self._run(vm, 0x306A2CC, 0x306A2D8)
        assert struct.unpack('<I', vm.mem_read(_OUTER + GATE, 4))[0] == initial_value
        self._run(vm, 0x306C12C, 0x306C138)
        vm.emu_start(0x306C198, 0, count=3)
        target = vm.reg_read(arm.UC_ARM64_REG_PC)
        assert target in (0x306C1A4, 0x306D7F0)
        return struct.unpack('<I', vm.mem_read(_OUTER + GATE, 4))[0], target

    def replay(self, outer: bytes, *, settings_seed: bytes | None = None) -> StillSource:
        """Run stock field copies on an outer snapshot and return a partial settings fixture.

        Only the copied fields and prologue stores are replayed. This does not
        combine an arbitrary live gate with independently constructed settings.
        """
        if len(outer) != OUTER_SIZE:
            raise ValueError('expected a 0x109A0-byte outer object')
        if settings_seed is not None and len(settings_seed) != SETTINGS_SIZE:
            raise ValueError('expected a 0xD88-byte settings seed')
        vm = self._machine()
        get, put = vm.reg_read, vm.reg_write
        vm.mem_write(_OUTER, outer)
        put(arm.UC_ARM64_REG_SP, _SP)
        put(arm.UC_ARM64_REG_X0, _OUTER)
        self._run(vm, 0x31C771C, 0x31C7768)
        caller_frame = get(arm.UC_ARM64_REG_X29)
        settings = get(arm.UC_ARM64_REG_X22)
        status = get(arm.UC_ARM64_REG_X24)
        if settings_seed is not None:
            # Draw skipped initialization from the seed. Keep the real prologue stores.
            vm.mem_write(settings + 8, settings_seed[8:])
        self._run(vm, 0x31C7FEC, 0x31C7FFC)
        self._run(vm, 0x31C8084, 0x31C8088)
        self._run(vm, 0x31C7824, 0x31C7828)  # X19 = this+0x10000
        self._run(vm, 0x31C85A8, 0x31C85B0)
        self._run(vm, 0x31C9588, CALL)
        root = get(arm.UC_ARM64_REG_X21)
        assert (root, get(arm.UC_ARM64_REG_X20)) == (_OUTER, _OUTER + 0xF000)
        assert (get(arm.UC_ARM64_REG_X0), get(arm.UC_ARM64_REG_X1)) == (settings, status)
        gate = struct.unpack('<I', vm.mem_read(root + GATE, 4))[0]
        snapshot = bytes(vm.mem_read(settings, SETTINGS_SIZE))

        # Follow both original BLs. Skip wrapper instrumentation and the
        # builder memset; only the builder's actual pair read is replayed.
        self._run(vm, CALL, 0x32C79C8)
        self._run(vm, 0x32C79CC, BUILDER)
        assert (get(arm.UC_ARM64_REG_X0), get(arm.UC_ARM64_REG_X1)) == (settings, status)
        self._run(vm, BUILDER, 0x3325C2C)
        assert (get(arm.UC_ARM64_REG_X19), get(arm.UC_ARM64_REG_X22)) == (settings, status)
        self._run(vm, 0x3326A3C, 0x3326A44)
        pair = get(arm.UC_ARM64_REG_W0), get(arm.UC_ARM64_REG_W1)
        batch = get(arm.UC_ARM64_REG_X20)
        self._run(vm, 0x33276BC, SEND)
        assert get(arm.UC_ARM64_REG_X1) == batch != settings
        command, size = get(arm.UC_ARM64_REG_W0), get(arm.UC_ARM64_REG_X2)

        # Independent post-return copy. Restore the caller frame/register
        # state; the builder epilogue and sender were not executed.
        put(arm.UC_ARM64_REG_X29, caller_frame)
        put(arm.UC_ARM64_REG_X20, _OUTER + 0xF000)
        self._run(vm, 0x31C965C, 0x31C9664)
        later = struct.unpack('<I', vm.mem_read(settings + LATER_IN_SETTINGS, 4))[0]
        return StillSource(snapshot, pair, gate, later, command, size)


def verify_reference(stock: Path = STOCK_AP):
    factory = FactoryStillSourceOrigin(stock)
    snapshots = []
    for native in (0, 1):
        gate, target = factory.sample_constructor_gate(native, initial_value=1 - native)
        assert (gate, target) == (native, (0x306D7F0, 0x306C1A4)[native])
        outer = bytearray(OUTER_SIZE)
        struct.pack_into('<I', outer, GATE, gate)
        struct.pack_into('<I', outer, OTHER_WORD, 0x12345678)
        seed = bytes([0xA5]) * SETTINGS_SIZE
        result = factory.replay(bytes(outer), settings_seed=seed)
        assert result.look_pair == (0, 0)
        assert struct.unpack_from('<II', result.settings, LOOK_IN_SETTINGS) == result.look_pair
        assert struct.unpack_from('<I', result.settings, OTHER_IN_SETTINGS)[0] == 0x12345678
        assert result.settings[LATER_IN_SETTINGS:LATER_IN_SETTINGS + 4] == bytes([0xA5]) * 4
        assert result.later_short_settings_word == gate
        assert result.outer_gate_at_call == gate and result.excludes_forced_zero == (gate != 1)
        assert (result.send_command, result.send_size) == (0x90030001, 0xA50)
        snapshots.append(result.settings)
    assert snapshots[0] == snapshots[1]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', type=Path, default=STOCK_AP)
    args = parser.parse_args()
    verify_reference(args.stock)
    print('AP still source: gate branches, field sources, builder input and send arguments verified')
