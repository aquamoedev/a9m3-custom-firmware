"""Offline A9M3 4.00 AP still-batch color replay, up to the sender call.

build_batch(settings, neutral_batch) -> bytes takes 0xD88 input bytes and an
external 0xA50-byte batch fixture. It replaces only the outer eight-byte
header and the nine complete color records. Use a zero fixture only if the
receiver skips non-color commands. This is not the full factory packer.

Unicorn executes AP instructions read through IDA MCP. The harness supplies
the frame and recorded register inputs for isolated header stores, applies
the initial memset to the owned spans, and skips other encoders, logging
and OSAL. The integration test calls verify_reference() to check the slices
against the local factory ELF. No device is opened.
"""

import hashlib
from pathlib import Path
import struct
import unittest

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn import arm64_const as arm


SETTINGS_SIZE, BATCH_SIZE = 0xD88, 0xA50
_SETTINGS, _FRAME = 0x2000000, 0x2002000
_BATCH = _FRAME + 0xB0  # X29 + s in 0x3325BF0

# Packet offset, command, STRB type instruction, STRH command instruction.
_RECORDS = (
    (0x1C0, 0x402F, (0x3325DA8, 'a0c30939'), (0x3325D54, 'a2e70479')),
    (0x1CC, 0x4030, (0x3325DAC, 'a0f30939'), (0x3325D60, 'a2ff0479')),
    (0x1D8, 0x4031, (0x3325DB0, 'a0230a39'), (0x3325D6C, 'a2170579')),
    (0x1E4, 0x4032, (0x3325DB4, 'a0530a39'), (0x3325D78, 'a22f0579')),
    (0x6DC, 0x40F3, (0x33262E4, 'a0331e39'), (0x33262E8, 'a21f0f79')),
    (0x6E8, 0x40F4, (0x33262F0, 'a0631e39'), (0x33262F4, 'a2370f79')),
    (0x6F4, 0x40F5, (0x33262FC, 'a0931e39'), (0x3326300, 'a24f0f79')),
    (0x700, 0x40F6, (0x3326308, 'a0c31e39'), (0x332630C, 'a2670f79')),
    (0x70C, 0x40F7, (0x3326314, 'a0f31e39'), (0x3326318, 'a27f0f79')),
)

_MODE_CALL, _MODE_RETURN, _MODE_ASSERT = 0x3326A3C, 0x3326A48, 0x33177AC
_ADJUST, _ADJUST_END, _CONTRAST_ASSERT = 0x3327078, 0x33270EC, 0x3327278
_SEND_SETUP, _SEND_CALL = 0x33276BC, 0x33276D8
_CODE = {
    0x3326574: 'a0c30239',  # outer type (W0=5)
    0x3326578: '600c8852',  # MOV W0, #0x4063
    0x3326580: 'a06701796102402963924129a1b700b9',  # outer command and sequence
    _MODE_CALL: '60065e298222079135c3ff97',
    0x3317718: (
        '1f400071810000540000801240000039c0035fd63f2c0071e8030054808f00f0'
        '00c0119100486138610000102088208b00001fd660008052f5ffff1740008052f3'
        'ffff1720008052f1ffff1700028052efffff17e0018052edffff1760028052ebff'
        'ff1780028052e9ffff1720028052e7ffff1740028052e5ffff17a0008052e3ffff'
        '17a0018052e1ffff175f000039c0035fd6'
    ),
    _ADJUST: (
        '602a47b96192da391f04007160b26039e2179f1a5f00006a000f0054603248b9'
        '1f140071480e00546046208b00706539a0130a3960965a39b4c3029181721e91'
        'a0531e39609a5a39a0831e39609e5a39a0b31e3960a25a39a0430a3960a65a39'
        'a0730a3960aa5a39a0e31e3960ae5a39a0131f39'
    ),
    0x3327264: '001800511f3c007168000054a1130a398effff1777c1ff97',
    _SEND_SETUP: 'e10314aa20008052050080d2040080d203008052024a81d26000b2727ef8ff97',
}
_CODE.update(store for _, _, type_store, command_store in _RECORDS
             for store in (type_store, command_store))
_TABLE = (0x450A470, bytes.fromhex('1600020406080e1012140a0c'))


def verify_reference():
    path=(Path(__file__).resolve().parents[2]/'unpacked/a9m3_fw/firmware.tar_unpacked'
          /'0700_part_image/dev/nflasha15_unpacked/lib/appFw.so')
    with path.open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()=='81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d'
        f.seek(0)
        elf=ELFFile(f)
        rows=[(va,bytes.fromhex(code)) for va,code in _CODE.items()]+[_TABLE]
        for va,raw in rows:
            off,=elf.address_offsets(va,len(raw))
            f.seek(off)
            assert f.read(len(raw))==raw, hex(va)


class FactoryBatchAssertion(ValueError):
    """The selected factory branch asserts, so no packet is returned."""


def build_batch(settings: bytes, neutral_batch: bytes) -> bytes:
    """Replay the audited color slices and return the raw 0xA50-byte batch.

    Contrast normally copies settings[0x6A4]. With u32(+0x728)==1 and bit 0
    of +0x82C set, unsigned index u32(+0x830) selects +0x95C+2*index
    for 0..5, falls back to +0x6A4 for 6..21, and raises
    FactoryBatchAssertion for larger values (native assert, not a clamp).
    The other seven adjustments preserve the raw bytes at +0x6A5..+0x6AB.
    """
    if len(settings) != SETTINGS_SIZE or len(neutral_batch) != BATCH_SIZE:
        raise ValueError('expected 0xD88 settings bytes and a 0xA50 batch fixture')
    vm = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    images = [(pc, bytes.fromhex(code)) for pc, code in _CODE.items()]
    for page in sorted({pc & ~0xFFF for pc, _ in images + [_TABLE]}):
        vm.mem_map(page, 0x1000)
    for pc, data in images + [_TABLE]:
        vm.mem_write(pc, data)
    vm.mem_map(_SETTINGS, 0x1000)
    vm.mem_map(_FRAME, 0x1000)
    vm.mem_write(_SETTINGS, bytes(settings))
    vm.mem_write(_BATCH, bytes(neutral_batch))

    # The real memset at 0x3325C2C clears the whole packer buffer. Scope
    # its effect to the owned slices here, so skipped records are retained.
    vm.mem_write(_BATCH, bytes(8))
    for offset, *_ in _RECORDS:
        vm.mem_write(_BATCH + offset, bytes(12))
    reg, put = vm.reg_read, vm.reg_write
    put(arm.UC_ARM64_REG_X19, _SETTINGS)
    put(arm.UC_ARM64_REG_X20, _BATCH)
    put(arm.UC_ARM64_REG_X29, _FRAME)
    put(arm.UC_ARM64_REG_SP, _FRAME + 0xFF0)

    def guard(_vm, pc, size, _):
        if pc == _MODE_ASSERT:
            raise FactoryBatchAssertion('invalid ColorMode base (AP 0x33177AC)')
        if pc == _CONTRAST_ASSERT:
            raise FactoryBatchAssertion('invalid table contrast index (AP 0x3327278)')
        if not any(start <= pc and pc + size <= start + len(data)
                   for start, data in images):
            raise AssertionError(f'left the audited AP slices at {pc:#x}')

    vm.hook_add(UC_HOOK_CODE, guard)

    def run(start, stop):
        vm.emu_start(start, stop, count=80)
        if reg(arm.UC_ARM64_REG_PC) != stop:
            raise AssertionError(f'AP slice at {start:#x} did not reach {stop:#x}')

    put(arm.UC_ARM64_REG_W0, 5)
    run(0x3326574, 0x332657C)
    run(0x3326580, 0x3326590)
    for _, command, (type_pc, _), (command_pc, _) in _RECORDS:
        put(arm.UC_ARM64_REG_W0, 5)
        put(arm.UC_ARM64_REG_W2, command)
        run(type_pc, type_pc + 4)
        run(command_pc, command_pc + 4)
    run(_MODE_CALL, _MODE_RETURN)
    run(_ADJUST, _ADJUST_END)
    run(_SEND_SETUP, _SEND_CALL)  # Stop before BL; no OSAL call.
    args = tuple(reg(r) for r in (arm.UC_ARM64_REG_X0, arm.UC_ARM64_REG_X1,
                                 arm.UC_ARM64_REG_X2, arm.UC_ARM64_REG_X3,
                                 arm.UC_ARM64_REG_X4, arm.UC_ARM64_REG_X5))
    if args != (0x90030001, _BATCH, BATCH_SIZE, 0, 0, 0):
        raise AssertionError(f'unexpected AP sender args: {args!r}')
    return bytes(vm.mem_read(args[1], args[2]))


class FactoryStillBatchTests(unittest.TestCase):
    sequence = 0xE1234567
    raw = bytes.fromhex('fd05fc8009837f01')

    def settings(self, selector, base):
        settings = bytearray(SETTINGS_SIZE)
        struct.pack_into('<I', settings, 0, self.sequence)
        struct.pack_into('<II', settings, 0xF0, selector, base)
        settings[0x6A4:0x6AC] = self.raw
        return settings

    def check_packet(self, selector, base, mode):
        neutral = bytes(range(256)) * 10 + bytes(range(80))
        expected = bytearray(neutral)
        expected[:8] = bytes.fromhex('05006340674523e1')
        for offset, header, payload in (
            (0x1C0, '05002f40', mode),
            (0x1CC, '05003040', 0xFD),
            (0x1D8, '05003140', 0x09),
            (0x1E4, '05003240', 0x83),
            (0x6DC, '0500f340', 0x05),
            (0x6E8, '0500f440', 0xFC),
            (0x6F4, '0500f540', 0x80),
            (0x700, '0500f640', 0x7F),
            (0x70C, '0500f740', 0x01),
        ):
            expected[offset:offset + 12] = bytes.fromhex(header) + bytes(4) + bytes((payload, 0, 0, 0))
        self.assertEqual(build_batch(self.settings(selector, base), neutral), expected)

    def test_direct_st(self):
        self.check_packet(0, 0, 0)

    def test_fl3(self):
        self.check_packet(0x12, 11, 0x14)

    def test_custom_st(self):
        self.check_packet(0xA, 0, 0)

    def test_special_selector_skips_base_lookup(self):
        self.check_packet(0x10, 0xFFFFFFFF, 0xFF)
        with self.assertRaisesRegex(FactoryBatchAssertion, 'ColorMode'):
            build_batch(self.settings(0, 12), bytes(BATCH_SIZE))

    def test_table_contrast_boundaries(self):
        settings = self.settings(0, 0)
        struct.pack_into('<I', settings, 0x728, 1)
        settings[0x95C:0x968] = bytes.fromhex('f211ed22ec33eb44ea55e966')
        for flag, index, expected in (
            (1, 0, 0xF2), (3, 5, 0xE9), (1, 6, 0xFD), (1, 21, 0xFD),
            (0, 22, 0xFD), (2, 0xFFFFFFFF, 0xFD),
        ):
            with self.subTest(flag=flag, index=index):
                settings[0x82C] = flag
                struct.pack_into('<I', settings, 0x830, index)
                self.assertEqual(build_batch(settings, bytes(BATCH_SIZE))[0x1D4], expected)
        settings[0x82C] = 1
        for index in (22, 0xFFFFFFFF):
            with self.subTest(index=index):
                struct.pack_into('<I', settings, 0x830, index)
                with self.assertRaisesRegex(FactoryBatchAssertion, 'contrast'):
                    build_batch(settings, bytes(BATCH_SIZE))


if __name__ == '__main__':
    unittest.main()
