"""Offline range and identity tests; no stock image needed for the unit cases."""
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'skills/a9m3-pilot-mem/scripts'))
import check_appfw as audit


class TestRanges(unittest.TestCase):
    loads = [audit.Load(0, 0, 16, 16, 5, 16), audit.Load(32, 16, 8, 24, 6, 16)]
    raw = bytes(range(32))

    def test_va_vs_offset(self):
        self.assertEqual(audit.check(self.raw, self.loads, 0, 1), (0, b'\0'))
        self.assertEqual(audit.check(self.raw, self.loads, 36, 4), (20, self.raw[20:24]))

    def test_reverse_mapping(self):
        self.assertEqual(audit.link_va(self.loads, 20, 4), 36)
        for offset, size in [(15, 2), (23, 2), (24, 1), (-1, 1)]:
            with self.subTest(offset=offset, size=size), self.assertRaises(ValueError):
                audit.link_va(self.loads, offset, size)
        with self.assertRaises(ValueError):
            audit.link_va(self.loads * 2, 0, 4)

    def test_gap_bss_cross_segment_overflow(self):
        for va, size in [(16, 1), (15, 2), (39, 2), (40, 1), (55, 1), (56, 1),
                         (-1, 1), (0, 0), (0, 4097), (2**64 - 2, 4)]:
            with self.subTest(va=va, size=size), self.assertRaises(ValueError):
                audit.check(self.raw, self.loads, va, size)
        adjacent = [self.loads[0], audit.Load(16, 16, 8, 8, 4, 16)]
        with self.assertRaises(ValueError):
            audit.file_offset(adjacent, 15, 2)

    def test_unreadable_and_ambiguous(self):
        for loads in [[audit.Load(0, 0, 16, 16, 2, 16)], self.loads * 2]:
            with self.assertRaises(ValueError):
                audit.file_offset(loads, 2, 4)

    def test_expected_equal_conflict_and_invalid_length(self):
        self.assertEqual(audit.check(self.raw, self.loads, 32, 2, b'\x10\x11')[0], 16)
        with self.assertRaisesRegex(ValueError, 'conflict'):
            audit.check(self.raw, self.loads, 32, 2, b'\x00\x00')
        with self.assertRaisesRegex(ValueError, 'length'):
            audit.check(self.raw, self.loads, 32, 2, b'\x10')
        load = [audit.Load(0, 0, 4096, 4096, 4, 16)]
        self.assertEqual(audit.check(bytes(4096), load, 0, 4096)[0], 0)
        audit.check(bytes(64), load, 0, 64, bytes(64))
        with self.assertRaisesRegex(ValueError, '64-byte'):
            audit.check(bytes(65), load, 0, 65, bytes(65))

    def test_replacement_is_never_applied(self):
        data = bytearray(self.raw)
        audit.check(data, self.loads, 0, 2, data[:2], b'AB')
        self.assertEqual(bytes(data), self.raw)
        for expected, replacement in [(None, b'AB'), (data[:2], b'A')]:
            with self.assertRaisesRegex(ValueError, 'equal-length'):
                audit.check(data, self.loads, 0, 2, expected, replacement)

    def test_reject_wrong_identity_before_elf_parse(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'fake.so'
            path.write_bytes(b'wrong')
            with self.assertRaisesRegex(ValueError, 'stock file'):
                audit.stock_image(path)
            with patch.object(audit, 'STOCK_BYTES', 5), self.assertRaisesRegex(ValueError, 'SHA-256'):
                audit.stock_image(path)
            self.assertEqual(path.read_bytes(), b'wrong')


class TestStock(unittest.TestCase):
    def test_cp_boot_layout(self):
        import check_cp
        import unicorn as uc
        from unicorn import arm_const as arm
        path = ROOT.parent / ('unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/'
                              'dev/nflasha8_unpacked/cpapp-b.bin')
        if not path.is_file():
            self.skipTest('external firmware extraction not installed')
        image = path.read_bytes()
        check_cp.audit(image)
        with self.assertRaises(RuntimeError):
            check_cp.audit(image[:-1] + b'X')
        # Replay the stock builder up to (but not including) MMU activation.
        for mode in (0, 1):
            with self.subTest(mode=mode):
                cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
                cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
                cpu.mem_map(0x100000, 0x3f00000)
                cpu.mem_write(check_cp.BASE, image)
                cpu.reg_write(arm.UC_ARM_REG_SP, 0x109f20)
                cpu.mem_write(0x3e42000, bytes([mode, 0]))
                calls = []

                def record(machine, *_):
                    calls.append(tuple(machine.reg_read(arm.UC_ARM_REG_R0 + i) for i in range(4)))

                cpu.hook_add(uc.UC_HOOK_CODE, record, begin=0x108768, end=0x108768)
                cpu.emu_start(0x108398, 0x108728, count=2000000)
                self.assertEqual(cpu.reg_read(arm.UC_ARM_REG_PC), 0x108728)
                for request in [(0x108000, 0x1000, 0x108000, 2),
                                (0x128000, 0xba38f0, 0xd0220000 if mode else 0x128000, 15),
                                (0xccc000, 0x6a7db8, 0xccc000, 13),
                                (0x1374000, 0x13bc78, 0x1374000, 12),
                                (0x14b1000, 0x78c18c, 0x14b1000, 12)]:
                    self.assertIn(request, calls)

    def test_repository_stock(self):
        sys.path.insert(0, str(ROOT))
        from build_a9m3_custom_sounds import STOCK_APPFW, STOCK_APPFW_SHA
        self.assertEqual(audit.STOCK_SHA256, STOCK_APPFW_SHA)
        if not STOCK_APPFW.is_file():
            self.skipTest('external firmware extraction not installed')
        raw, loads = audit.stock_image(STOCK_APPFW)
        self.assertEqual(audit.check(raw, loads, 0, 4, b'\x7fELF'), (0, b'\x7fELF'))
        self.assertEqual(len(loads), 2)
        self.assertEqual(audit.file_offset(loads, 0x4989158, 1), 0x4979158)
        with self.assertRaisesRegex(ValueError, 'zero-fill'):
            audit.check(raw, loads, 0x5cc61d0, 1)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), STOCK_APPFW_SHA)


if __name__ == '__main__':
    unittest.main()
