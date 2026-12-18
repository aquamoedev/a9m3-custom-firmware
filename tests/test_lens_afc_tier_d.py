"""Tier D: synthetic lens/IMX810 state, original deadline/queue/recheck code.

No on-camera measurements. The stock vtable and command mask execute. Fixtures
replace scheduling, trace sinks, locks and the clock. The supplied initial VD
period and camera object state are hypotheses, not captured CP telemetry.
"""
from pathlib import Path
import struct
import sys
from uuid import uuid4
import unittest

from unicorn import arm_const as a

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_lens_afc_tier_d as tier
import audit_boot_page_tables as boot
from lens_unlock_replay import CP, STATE, ARG, LENS, OUT, STACK
from test_lens_wait_chain import fixture, NOW, LENS_WAIT, EXCLUSION

VTABLE = 0x1086A20
TARGETS = (0xC932, 0xC583)


def word(vm, address):
    return struct.unpack('<I', vm.read(address, 4))[0]


def replay(image, ident, period=2133, *, focus_wait=False, declared=False, time_offset=0):
    vm, _ = fixture(image, NOW, period)
    sequence, context, args = STATE, 0x2120000, ARG
    vm.lens(ident)
    vm.u.mem_write(LENS + 1, bytes([255 if declared else 0]) * 16)
    vm.byte(0x14BA660, 1)
    vm.byte(0x1BD0D95, 0)
    vm.run(0xB271FE, count=30000)
    vm.byte(0x14AE248, 1)
    vm.byte(0x1AA41C4, 0)
    vm.word(sequence, VTABLE)
    vm.word(sequence + 0x28, 7)
    vm.word(sequence + 0x2C, NOW)
    vm.word(context + 0x3D14, 7)
    vm.word(context + 0xA2C, period)
    vm.word(context + 0xBCC, 4)
    vm.word(args, period)
    vm.word(args + 0x10, 8)
    vm.word(LENS_WAIT + 0x44, 1)
    if focus_wait:
        vm.word(LENS_WAIT, 0x13B759C)
        vm.word(LENS_WAIT + 16, 5)
        vm.word(0x1AA51D8, 1)
    queue = []

    def enqueue(peer):
        ptr = peer.u.reg_read(a.UC_ARM_REG_R1)
        queue.append((struct.unpack('<5I', peer.read(ptr, 20)), peer.u.reg_read(a.UC_ARM_REG_R2)))
        peer.ret(0)

    vm.boundaries[0x566464] = enqueue
    for pc in (0x644D0C, 0x645164, 0xA3F052, 0xBEAC10, 0xB0B2CA):
        vm.boundaries[pc] = lambda peer: peer.ret(0)
    vm.run(0xA900DA, sequence, context, args, NOW)
    required = {0xAA4010, 0xA8E288, 0xAA35A6, 0xB0B0E4, 0xB19282}
    if not required.issubset(vm.trace) or queue != [((0x8D619F, 0, 0xB192A3, 0, 0), 0x1AA3838)]:
        raise AssertionError('Expected native IMX810 dispatch and deadline descriptor')
    delta = word(vm, sequence + 4)
    if word(vm, sequence + 0x1C) != NOW + delta or word(vm, 0x1AA3838) != NOW + delta:
        raise AssertionError('Deadline or interval lost before enqueue')
    desc, ptr = queue[0]
    vm.run(desc[2] & ~1, ptr)
    if 0xB18962 not in vm.trace or word(vm, LENS_WAIT + 24) != NOW + delta:
        raise AssertionError('Native callback did not publish the deadline')
    vm.boundaries[0x803750] = lambda peer: peer.ret(NOW + time_offset)
    count = vm.run(0xB193CE, 0, period, OUT)
    if 0xB18C32 not in vm.trace:
        raise AssertionError('Expected the sequencer deadline recheck')
    return dict(delta_ticks=delta, wait_count=count, reason=word(vm, OUT),
                support_4a=vm.read(0x17B0B28 + 0x4A, 1)[0])


def replay_bof_parent(image, ident, period, elapsed):
    """Use stock argument producers. The period and previous clock remain fixtures."""
    parent, sequence = STATE, 0x1A12130
    vm, _ = fixture(image, NOW, period)
    vm.lens(ident)
    vm.u.mem_write(EXCLUSION, bytes(32))
    vm.word(0x1A14210, sequence)
    vm.word(sequence, VTABLE)
    vm.word(sequence + 0x28, 7)
    vm.word(parent + 0x3D34, 7)
    vm.word(parent + 0x228, 1)
    vm.word(parent + 0xBEC, 4)
    vm.word(parent + 0x9F4, 8)
    vm.word(parent + 0x170C, period)
    vm.word(parent + 0x5B98, 0x2120000)
    vm.word(0x1A18BD4 + 0x14, 0x2130000)
    vm.word(0x1A18BD4 + 0x10, 0x2130100)
    queue = []

    def enqueue(peer):
        ptr = peer.u.reg_read(a.UC_ARM_REG_R1)
        queue.append((peer.u.reg_read(a.UC_ARM_REG_R2), word(peer, ptr + 8)))
        peer.ret(0)

    vm.boundaries[0x566464] = enqueue
    # OS, tracing, AF bookkeeping, sensor lookup and other external services.
    for pc in (0xA3F052, 0xBEAC10, 0x640580, 0xBB81C0, 0xBDE07A, 0xAAAA94,
               0xA845AE, 0xA845BA, 0xAA352A, 0xAD1148, 0xBC13EE, 0xBB4D66,
               0xA2F4CA, 0x3DDB80):
        vm.boundaries[pc] = lambda peer: peer.ret(0)
    vm.boundaries[0xAA2772] = lambda peer: peer.ret(1)
    vm.boundaries[0xA0F0BA] = lambda peer: peer.ret(0x2131000)

    def window(start, stop):
        # Stop inside the callee, before the remainder of the unrelated stage.
        vm.trace.clear()
        vm.u.reg_write(a.UC_ARM_REG_SP, STACK)
        vm.u.reg_write(a.UC_ARM_REG_R0, parent)
        vm.u.reg_write(a.UC_ARM_REG_R1, 0)
        vm.u.emu_start(start | 1, stop, count=20000)
        if vm.u.reg_read(a.UC_ARM_REG_PC) != stop:
            raise AssertionError(f'Failed to reach {stop:#x}')

    vm.run(0x4FD458, parent)
    if (word(vm, parent + 0xA48), word(vm, parent + 0xA4C)) != (0, period):
        raise AssertionError('Fast BOF initialization changed')
    vm.word(0x1B004F8, (NOW - elapsed) & 0xFFFFFFFF)
    window(0x4FBA80, 0xA8F33C)
    if word(vm, sequence + 0x2C) != (NOW - elapsed) & 0xFFFFFFFF:
        raise AssertionError('Previous timestamp did not reach sequence slot')
    window(0x503860, 0xA8F924)
    required = {0x503902, 0xA17ABC, 0xAA20AA, 0xA933F8, 0xA8F7FC, 0xA900DA,
                0xAA4058, 0xA8E2BA, 0xAA35A6, 0xB19282}
    if not required.issubset(vm.trace) or queue != [(0x1AA3838, 0xB192A3)]:
        raise AssertionError('Expected BOF caller to reach both gates and enqueue')
    deadline = word(vm, sequence + 0x1C)
    if deadline != word(vm, 0x1AA3838):
        raise AssertionError('Queue argument differs from sequence deadline')
    selected = tuple(pc in vm.trace for pc in (0x11907E, 0x11917E))
    return word(vm, sequence + 4), deadline - NOW, selected


class TierDTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = tier.tier_a()
        cls.image = tier.candidate(cls.base)

    def test_bof_period_and_elapsed_are_independent(self):
        # Same nominal 8 ms in all cases. Time already spent is not recoverable.
        for ident in TARGETS:
            for period, elapsed, baseline, candidate, active in (
                (2133, 0, 133312, 16664, True),
                (2133, 16664, 116648, 0, True),
                (2133, 133312, 0, 0, True),
                (4266, 0, 133312, 133312, False),
                (4266, 33328, 99984, 99984, False),
            ):
                with self.subTest(ident=ident, period=period, elapsed=elapsed):
                    for image, remaining, taken in ((self.base, baseline, False),
                                                    (self.image, candidate, active)):
                        self.assertEqual(replay_bof_parent(image, ident, period, elapsed),
                                         (elapsed + remaining, remaining, (taken, taken)))

    def test_isolated_gates_and_paired_deadline(self):
        # Ablate each of the two branches independently in RAM.
        for mask, delta in enumerate((133312, 99984, 133312, 16664)):
            data = bytearray(self.image)
            for i, site in enumerate((0xAA4058, 0xA8E2BA)):
                if not mask & (1 << i):
                    off = site - 0x108000
                    data[off:off+4] = self.base[off:off+4]
            for ident in TARGETS:
                for declared in (False, True):
                    row = replay(bytes(data), ident, declared=declared)
                    self.assertEqual(row['delta_ticks'], delta)
                    self.assertEqual(row['support_4a'], 0)
                    self.assertEqual(row['wait_count'], 1 if mask == 3 else 6)

    def test_focus_wait_still_requires_completion(self):
        for ident in TARGETS:
            self.assertEqual(replay(self.base, ident, time_offset=16664)['wait_count'], 6)
            ready = replay(self.image, ident, time_offset=16664)
            pending = replay(self.image, ident, time_offset=16664, focus_wait=True)
            self.assertEqual(ready['wait_count'], 0)
            self.assertEqual(pending['wait_count'], 1)
            self.assertTrue(pending['reason'] & 2)

    def test_other_ids_and_slower_inputs_match_tier_a(self):
        for ident, period in ((0xC123, 2133), (0x1F73, 2133), (0x8051, 2133),
                              (0xC932, 4266), (0xC583, 8448), (0xC932, 16896)):
            self.assertEqual(replay(self.base, ident, period, declared=True),
                             replay(self.image, ident, period, declared=True))

    def test_selector_abi_and_fallbacks(self):
        vm = CP(self.image)
        # Check both instructions in situ up to the exact original continuation.
        for site, reg, original in ((0xAA4058, a.UC_ARM_REG_R0, 133334),
                                    (0xA8E2BA, a.UC_ARM_REG_R1, 100000)):
            for ticks in (15999, 16000, 16664, 17000, 17001, 33328):
                for ident, mount, category, vt, spacing, lif in (
                        (0xC932, 1, 4, VTABLE, 24, LENS), (0xC583, 1, 4, VTABLE, 24, LENS),
                        (0xC933, 1, 4, VTABLE, 24, LENS), (0xC932, 0, 4, VTABLE, 24, LENS),
                        (0xC932, 1, 2, VTABLE, 24, LENS), (0xC932, 1, 4, 0x1086B0C, 24, LENS),
                        (0xC932, 1, 4, VTABLE, 28, LENS), (0xC932, 1, 4, VTABLE, 24, 0),
                        (0xC932, 1, 4, VTABLE, 24, 0xFFFFFFFF)):
                    vm.lens(ident, present=mount, category=category)
                    vm.word(STATE, vt)
                    vm.word(0x1AAF528, lif)
                    regs = {a.UC_ARM_REG_R0: 0xABCD, a.UC_ARM_REG_R1: 0x1234,
                            a.UC_ARM_REG_R2: 99, a.UC_ARM_REG_R3: 98, a.UC_ARM_REG_R4: ticks,
                            a.UC_ARM_REG_R5: STATE + 4 + spacing, a.UC_ARM_REG_R6: STATE + 4}
                    for key, value in regs.items():
                        vm.u.reg_write(key, value)
                    vm.run(site, end=site + 8)
                    selected = (ident in TARGETS and mount and category == 4 and vt == VTABLE
                                and spacing == 24 and lif == LENS and 16000 <= ticks <= 17000)
                    regs[reg] = ticks if selected else original
                    self.assertEqual({key: vm.u.reg_read(key) for key in regs}, regs)
                    self.assertEqual(vm.writes, [])

    def test_solid_page_retention(self):
        for mode, expected in ((0, 0x11963E), (1, 0xD021163E)):
            tables = boot.build(self.image, mode, run_solid=True)
            self.assertEqual(tables[5](tier.PAGE), expected)
            self.assertEqual(tables[6](tier.PAGE), expected)

    def test_wrong_base_or_existing_destination_rejected(self):
        with self.assertRaises(ValueError):
            tier.candidate(self.image)
        # Inherit workspace permissions. Windows 0700 temp dirs can exclude the test token.
        directory = tier.ref.ALLOWED_ROOT / f'test-existing-{uuid4().hex}'
        directory.mkdir(parents=True)
        try:
            with self.assertRaises(FileExistsError):
                tier.build(directory)
        finally:
            directory.rmdir()


if __name__ == '__main__':
    unittest.main(verbosity=2)
