"""Offline replay of the A9M3 4.00 still color-space record within 0x4063.

encode_record() returns the 12 bytes at batch offset RECORD_OFFSET (0x220).
consume_record() calls the native CP setter directly, with logging disabled,
and returns the four bytes actually written to current settings +0xAFC.
The CP replay does not run the source callback, batch dispatcher, or ISP.
Both functions use the local stock images; no firmware or device is changed.
"""

from functools import lru_cache
import hashlib
from pathlib import Path
import struct
import unittest

from elftools.elf.elffile import ELFFile
from unicorn import (UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
                     UC_MODE_ARM, UC_PROT_READ, UC_PROT_EXEC, Uc)
from unicorn import arm_const as arm, arm64_const as a64


SETTINGS_SIZE = 0xD88
RECORD_OFFSET, RECORD_SIZE = 0x220, 12
COLOR_SPACE_OFFSET, HLG_PHOTO_OFFSET = 0x678, 0x67C
HLG_ON, HLG_OFF = 0, 1  # AP model values, distinct from the record byte.
CP_COLOR_SPACE_OFFSET = 0xAFC

_DEV = (Path(__file__).resolve().parents[2] / 'unpacked/a9m3_fw'
        / 'firmware.tar_unpacked/0700_part_image/dev')
_AP = _DEV / 'nflasha15_unpacked/lib/appFw.so'
_CP = _DEV / 'nflasha8_unpacked/cpapp-b.bin'
_AP_SHA = '81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d'
_CP_SHA = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
_AP_SPANS = (
    (0x3325C34, 0x3325C38),  # MOV W0, #5, from the batch header initialization
    (0x3325DDC, 0x3325DE8),  # 0x4044 and type 5 stores
    (0x33267D8, 0x33267E8),  # both settings loads, destination, BL
    (0x33175D0, 0x33175F8),  # set_color_space_i branch entry
    (0x3317690, 0x33176B8),  # normal output stores and returns
)
_AP_REJECT = {
    0x33175F8: 'still_color_space_t',
    0x33176B8: 'still_hlg_photo_t',
}
_CP_BASE = 0x108000
_CP_ENTRY, _CP_END = 0x38744C, 0x38747C
_CP_SETTINGS, _CP_SETTINGS_SIZE = 0x016B7BC8, 0xEF4
_CP_LOG = 0x01B03048
_PAGE = 0x1000


class FactoryColorSpaceAssertion(ValueError):
    """The factory AP path reaches an assertion; this replay stops there."""


@lru_cache(maxsize=1)
def _ap_code():
    with _AP.open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != _AP_SHA:
            raise ValueError('expected the original A9M3 4.00 AP image')
        f.seek(0)
        elf = ELFFile(f)
        slices = []
        for start, end in _AP_SPANS:
            size = end - start
            offset, = elf.address_offsets(start, size)
            f.seek(offset)
            slices.append((start, f.read(size)))
        return tuple(slices)


@lru_cache(maxsize=1)
def _cp_code():
    stock = _CP.read_bytes()
    if hashlib.sha256(stock).hexdigest() != _CP_SHA:
        raise ValueError('expected the original A9M3 4.00 CP image')
    return ((_CP_ENTRY, stock[_CP_ENTRY - _CP_BASE:_CP_END - _CP_BASE]),)


def _map_code(vm, slices):
    pages = {page for pc, code in slices
             for page in range(pc & -_PAGE, (pc + len(code) + _PAGE - 1) & -_PAGE, _PAGE)}
    for page in pages:
        vm.mem_map(page, _PAGE)
    for pc, code in slices:
        vm.mem_write(pc, code)
    for page in pages:
        vm.mem_protect(page, _PAGE, UC_PROT_READ | UC_PROT_EXEC)


def _guard(vm, slices, rejected=None):
    def on_code(_vm, pc, size, _):
        if rejected and pc in rejected:
            raise FactoryColorSpaceAssertion(f'invalid {rejected[pc]} (AP {pc:#x})')
        if not any(start <= pc and pc + size <= start + len(code)
                   for start, code in slices):
            raise AssertionError(f'left audited code at {pc:#x}')

    vm.hook_add(UC_HOOK_CODE, on_code)


def encode_record(settings: bytes) -> bytes:
    """Run the AP batch header stores and set_color_space_i for 0xD88 settings bytes.

    HLG ON (0) writes 3 without inspecting color space. HLG OFF (1)
    maps color space 0/1 to 0/1. Any branch into the factory assertion
    raises FactoryColorSpaceAssertion; the assertion body is not emulated.
    """
    settings = bytes(settings)
    if len(settings) != SETTINGS_SIZE:
        raise ValueError('expected 0xD88 AP settings bytes')
    vm = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    code = _ap_code()
    _map_code(vm, code)
    source, frame = 0x02000000, 0x02002000
    batch = frame + 0xB0
    vm.mem_map(source, _PAGE)
    vm.mem_write(source, settings)
    vm.mem_protect(source, _PAGE, UC_PROT_READ)
    vm.mem_map(frame, _PAGE)  # Zeroed record, matching the batch's initial memset.
    for reg, value in ((a64.UC_ARM64_REG_X19, source), (a64.UC_ARM64_REG_X20, batch),
                       (a64.UC_ARM64_REG_X29, frame), (a64.UC_ARM64_REG_SP, frame + 0xFF0)):
        vm.reg_write(reg, value)
    _guard(vm, code, _AP_REJECT)
    for start, end in _AP_SPANS[:3]:
        vm.emu_start(start, end, count=32)
        if vm.reg_read(a64.UC_ARM64_REG_PC) != end:
            raise AssertionError(f'AP slice {start:#x} did not return to {end:#x}')
    return bytes(vm.mem_read(batch + RECORD_OFFSET, RECORD_SIZE))


def consume_record(record: bytes) -> bytes:
    """Return the native CP write at +0xAFC; assert it is the only memory write.

    Accept a 12-byte type-5/0x4044 record. The CP setter itself accepts
    any unsigned payload byte, including values outside normal AP output.
    """
    record = bytes(record)
    if (len(record) != RECORD_SIZE or record[0] != 5
            or struct.unpack_from('<H', record, 2)[0] != 0x4044):
        raise ValueError('expected a 12-byte type-5/0x4044 record')
    vm = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    vm.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    code = _cp_code()
    _map_code(vm, code)
    packet, stop = 0x04100000, 0x04101000
    vm.mem_map(packet, _PAGE)
    vm.mem_write(packet, record)
    vm.mem_protect(packet, _PAGE, UC_PROT_READ)
    vm.mem_map(_CP_LOG & -_PAGE, _PAGE)  # Zero log-enable bit at +0x32.
    vm.mem_protect(_CP_LOG & -_PAGE, _PAGE, UC_PROT_READ)
    vm.mem_map(_CP_SETTINGS & -_PAGE, 2 * _PAGE)
    before = b'\xA5' * _CP_SETTINGS_SIZE
    vm.mem_write(_CP_SETTINGS, before)
    target = _CP_SETTINGS + CP_COLOR_SPACE_OFFSET
    writes = []

    def on_write(_vm, _access, addr, size, value, _):
        event = vm.reg_read(arm.UC_ARM_REG_PC), addr, size
        if event != (0x387456, target, 4):
            raise AssertionError(f'unexpected CP write (PC/address/size): {event!r}')
        writes.append(value.to_bytes(4, 'little'))

    _guard(vm, code)
    vm.hook_add(UC_HOOK_MEM_WRITE, on_write)
    vm.reg_write(arm.UC_ARM_REG_R0, packet)
    vm.reg_write(arm.UC_ARM_REG_LR, stop | 1)
    vm.emu_start(_CP_ENTRY | 1, stop, count=32)
    if (vm.reg_read(arm.UC_ARM_REG_PC) != stop
            or vm.reg_read(arm.UC_ARM_REG_R0) != 1 or len(writes) != 1):
        raise AssertionError('expected one CP write and native return value 1')
    after = bytes(vm.mem_read(_CP_SETTINGS, _CP_SETTINGS_SIZE))
    offset = CP_COLOR_SPACE_OFFSET
    if after != before[:offset] + writes[0] + before[offset + 4:]:
        raise AssertionError('CP settings readback differs from the audited write')
    return after[offset:offset + 4]


class FactoryStillColorSpaceTests(unittest.TestCase):
    def test_legal_round_trips(self):
        for selector, color_space, value in ((HLG_OFF, 0, 0), (HLG_OFF, 1, 1),
                                              (HLG_ON, 0, 3), (HLG_ON, 1, 3),
                                              (HLG_ON, 0xFFFFFFFF, 3)):
            with self.subTest(selector=selector, color_space=color_space):
                settings = bytearray(SETTINGS_SIZE)
                struct.pack_into('<II', settings, COLOR_SPACE_OFFSET, color_space, selector)
                record = encode_record(settings)
                self.assertEqual(record, struct.pack('<BBHIB3x', 5, 0, 0x4044, 0, value))
                self.assertEqual(consume_record(record), struct.pack('<I', value))

    def test_invalid_unmasked_inputs(self):
        for selector, color_space, name in ((2, 0, 'still_hlg_photo_t'),
                                            (0xFFFFFFFF, 1, 'still_hlg_photo_t'),
                                            (1, 2, 'still_color_space_t'),
                                            (1, 0xFFFFFFFF, 'still_color_space_t')):
            with self.subTest(selector=selector, color_space=color_space):
                settings = bytearray(SETTINGS_SIZE)
                struct.pack_into('<II', settings, COLOR_SPACE_OFFSET, color_space, selector)
                with self.assertRaisesRegex(FactoryColorSpaceAssertion, name):
                    encode_record(settings)

    def test_cp_zero_extends_and_ignores_padding(self):
        record = bytes.fromhex('0500444078563412fe112233')
        self.assertEqual(consume_record(record), bytes.fromhex('fe000000'))


if __name__ == '__main__':
    unittest.main()
