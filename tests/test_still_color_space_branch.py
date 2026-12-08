"""Replay the stock still color-space branch on the CN2 factory tables.

The fixture supplies AP settings, zeroed work memory and the capture
context needed by Replay: dispatch case 0, its late color edge, preset
choice 0 and the direct CC1 caller. The AP encoder and CP setter run in
separate VMs. This test hands the four observed current-settings bytes to
Replay.select, which stages them for its native snapshot-copy slice.
The source callback, batch transport/dispatch, association with a real
capture, and the rest of the ISP are outside this replay.
"""

import hashlib
import struct
import unittest
from unicorn import UC_HOOK_MEM_READ

from factory_still_color_base import (
    CC1_BANK, CHOICE, CN2_SHA256, MATRIX_BANK, STACK, STOCK_CP, STOP, TEMPLATE,
    Replay, read_cp_ranges,
)
from factory_still_color_space import (
    COLOR_SPACE_OFFSET, HLG_PHOTO_OFFSET, SETTINGS_SIZE,
    consume_record, encode_record,
)


def equal_count(left, right):
    return sum(a == b for a, b in zip(left, right, strict=True))


class StillColorSpaceBranchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.template = TEMPLATE.read_bytes()
        if hashlib.sha256(cls.template).hexdigest() != CN2_SHA256:
            raise ValueError('expected the original ILCE-9M3 4.00 CN2 settings template')
        cls.cp_ranges = read_cp_ranges(STOCK_CP)

    def replay_cc1(self, replay, mode, bank):
        self.assertEqual(replay.cc1_entry(), mode)
        # Zeroed fixture A+3 short-circuits the alternate-table gate.
        self.assertEqual(bytes(replay.vm.mem_read(replay.word(replay.a) + 3, 1)), b'\0')
        output = replay.reg('r0')
        replay.regs(lr=STOP | 1)
        replay.reads.clear()
        replay.run(0x7AB8B4, STOP)

        base = CC1_BANK + 0x1250 + 0x40 * bank
        self.assertIn((CC1_BANK + 0x1200 + mode, 1), replay.reads)
        self.assertNotIn((CC1_BANK + 0x2001, 1), replay.reads)
        self.assertTrue({(base + 2*i, 2) for i in range(24)} <= set(replay.reads))
        raw = struct.unpack_from('<24h', self.template, 0x1CDD94 + base - CC1_BANK)
        native = struct.unpack('<24h', replay.vm.mem_read(output, 48))

        # The fixture has no extra CC1 corrections. The native output
        # stores B and the two absolute endpoints, while BK4 stores deltas.
        absolute = raw[:8] + tuple(raw[i % 8] + raw[i] for i in range(8, 24))
        self.assertEqual(native, absolute)
        return raw, native

    def replay_matrices(self, replay, mode, bank):
        base = MATRIX_BANK + 0x1E0 + 0x300 * bank
        raw = struct.unpack_from('<288h', self.template, 0x1D24C4 + base - MATRIX_BANK)
        native = []
        replay.reads.clear()
        # Group inputs 0..15 and zero descriptor adjustments are supplied
        # by the fixture; each call returns three 3x3 matrices.
        for group in range(16):
            self.assertEqual(replay.matrix_entry(group), mode)
            output = replay.reg('r0')
            replay.regs(lr=STOP | 1)
            replay.run(0x7AB662, STOP)
            actual = struct.unpack('<27h', replay.vm.mem_read(output, 54))
            expected = []
            for end in range(3):
                i = (end * 16 + group) * 6
                a, b, c, d, e, f = raw[i:i+6]
                expected.extend((a+b, -a, -b, -c, c+d, -d, -e, -f, e+f))
            self.assertEqual(actual, tuple(expected), f'matrix group {group}')
            native.extend(actual)

        self.assertIn((MATRIX_BANK + 0x196 + mode, 1), replay.reads)
        self.assertTrue({(base + 2*i, 2) for i in range(288)} <= set(replay.reads))
        return raw, tuple(native)

    def test_cc1_and_matrix_follow_distinct_descriptor_members(self):
        replay = Replay(self.template, self.cp_ranges)
        replay.build()
        replay.dispatch_case0()
        # Split two addresses which coincide in the stock build fixture.
        # This is a diagnostic input, not a claim the camera relocates B[2].
        alternate = STOP + 0x400
        replay.write(replay.b + 8, struct.pack('<I', alternate))
        watched = {CHOICE + 1, alternate + 1}
        mode_reads = []
        def observe(vm, access, addr, size, value, data):
            if addr in watched and size == 1:
                mode_reads.append((replay.reg('pc'), addr))
        replay.vm.hook_add(UC_HOOK_MEM_READ, observe)
        for space, cc, matrix in ((3, 0x31, 0), (0, 0, 0x31)):
            replay.write(CHOICE, bytes((0, matrix)))
            replay.write(alternate, bytes((0xA5, 0xA5)))
            self.assertEqual(replay.select(space), cc)
            self.assertEqual(bytes(replay.vm.mem_read(CHOICE, 2)), bytes((0, matrix)))
            self.assertEqual(bytes(replay.vm.mem_read(alternate, 2)), bytes((0, cc)))
            mode_reads.clear()
            self.replay_cc1(replay, cc, 19 if cc else 0)
            self.assertEqual(mode_reads, [(0x246CC6, alternate + 1)])
            mode_reads.clear()
            self.replay_matrices(replay, matrix, 19 if matrix else 0)
            self.assertEqual(mode_reads, [(0x7AA8C6, CHOICE + 1)] * 16)

    def test_legal_settings_reach_stock_color_tables(self):
        results = {}
        # AP color space, AP HLG selector, expected CP value, CC mode, bank.
        for color_space, hlg, value, mode, bank in (
            (0, 1, 0, 0, 0),
            (1, 1, 1, 0, 0),
            (0, 0, 3, 0x31, 19),
        ):
            with self.subTest(cp_value=value):
                settings = bytearray(SETTINGS_SIZE)
                struct.pack_into('<I', settings, COLOR_SPACE_OFFSET, color_space)
                struct.pack_into('<I', settings, HLG_PHOTO_OFFSET, hlg)
                record = encode_record(settings)
                self.assertEqual(record, struct.pack('<BBHIB3x', 5, 0, 0x4044, 0, value))
                current_afc = consume_record(record)
                self.assertEqual(current_afc, struct.pack('<I', value))

                replay = Replay(self.template, self.cp_ranges)
                replay.build()
                replay.dispatch_case0()
                # Use the observed setter write, never the expected value,
                # as input to the existing snapshot/selector fixture.
                desc34, = struct.unpack('<I', current_afc)
                self.assertEqual(replay.select(desc34), mode)
                cc1, cc1_native = self.replay_cc1(replay, mode, bank)
                matrix, matrix_native = self.replay_matrices(replay, mode, bank)
                results[value] = cc1, cc1_native, matrix, matrix_native

        if set(results) == {0, 1, 3}:  # On subTest failure, keep its original diagnosis.
            self.assertEqual(results[0], results[1])
            self.assertEqual(
                tuple(equal_count(a, b) for a, b in zip(results[0], results[3], strict=True)),
                (4, 0, 8, 8),
                'matching elements: CC1 raw/absolute and matrix raw/native',
            )


if __name__ == '__main__':
    unittest.main()
