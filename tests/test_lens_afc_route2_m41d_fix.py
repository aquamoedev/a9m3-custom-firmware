"""Offline regression for the tracking-preserving M4-1D fix."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]

import build_lens_afc_route2 as r2
import build_lens_afc_route2_m41d_fix as fix
import build_lens_afc_route2_p1 as p1
import lens_route2_replay as t
import test_lens_afc_route2_l1 as l1_tests


class Route2M41DFixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = r2.BASE_FILE.read_bytes()
        (cls.image, cls.c5r, cls.e1, cls.l1, cls.route2,
         cls.base_again, cls.sections, cls.spans) = fix.assemble_fix(cls.base)

    def test_deterministic_image_and_layout(self):
        self.assertEqual(r2.sha(self.image), '6955426abb889ca2d527cc74c2d83e0cef39cdd66caca28021287bdf4b4c6c34')
        self.assertEqual(len(self.image), r2.SIZE)
        self.assertEqual(r2.at(self.image, fix.SITE_L1_CALL, 4).hex(), r2.asm(f'bl {fix.P3_GUARD:#x}', fix.SITE_L1_CALL).hex())
        self.assertEqual(r2.at(self.image, fix.HOLD_SITE, 4).hex(), r2.asm(f'b.w {fix.HOLD_ENTRY:#x}', fix.HOLD_SITE).hex())
        self.assertNotEqual(r2.at(self.image, fix.HOLD_ENTRY, 126), bytes(126))
        self.assertNotEqual(r2.at(self.image, fix.FIX_M41D_GUARD, 132), bytes(132))
        self.assertEqual(tuple(r2.OSPI + i for i in range(0, r2.SIZE, 4096)
                         if self.c5r[i:i+4096] != self.image[i:i+4096]),
                         (0x00211000, 0x00B8A000, 0x00BEE000))

    def test_balanced_keeps_mode1_real_tracking_path(self):
        for ident in (t.SIG, t.SAM):
            for fps in (60, 120):
                for prio in (0, 2):
                    vm = t.setup(self.image, ident)
                    vm.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    got = l1_tests.run_selector(vm, fps)
                    self.assertEqual(got[0], 1, (ident, fps, prio, got))
                    vm_c5 = t.setup(self.c5r, ident)
                    vm_c5.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    self.assertEqual(got, l1_tests.run_selector(vm_c5, fps))

    def test_release_keeps_m4_fast_path(self):
        for ident in (t.SIG, t.SAM):
            for fps in (60, 120):
                vm = t.setup(self.image, ident)
                vm.word(p1.SYNC_AFC_PRIO_ADDR, 1)
                self.assertEqual(l1_tests.run_selector(vm, fps)[0], 2)

    def test_m41d_guard_is_release_only_and_cadence_bound(self):
        def guard(prio=1, cadence=8, mode=4):
            vm = t.setup(self.image, t.SIG)
            vm.word(fix.MODE_ADDR, mode)
            vm.word(fix.SYNC_MAIN_ADDR + fix.SYNC_AFC_PRIO_OFF, prio)
            vm.word(t.SYNC + 0x1E18, cadence)
            vm.byte(fix.B1D_BLK_ADDR, 0)
            return vm.run(fix.FIX_M41D_GUARD)
        self.assertEqual(guard(1, 8), 1)
        self.assertEqual(guard(1, 16), 1)
        self.assertEqual(guard(0, 8), 0)
        self.assertEqual(guard(2, 8), 0)
        self.assertEqual(guard(1, 33), 0)
        self.assertEqual(guard(1, 8, 2), 0)


if __name__ == '__main__':
    unittest.main()
