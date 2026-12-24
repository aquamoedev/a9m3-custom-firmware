"""Offline regression for the current-Sync-pointer M4-1D fix."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]

import build_lens_afc_route2 as r2
import build_lens_afc_route2_m41d_syncptr_fix as fix
import build_lens_afc_route2_p1 as p1
import lens_route2_replay as t
import test_lens_afc_route2_l1 as l1_tests


class Route2M41DSyncPointerFixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = fix.assemble_syncptr(r2.BASE_FILE.read_bytes())

    def select(self, pointer, priority, fps=120):
        vm = t.setup(self.image, t.SIG)
        vm.word(p1.SYNC_PTR_ADDR, pointer)
        vm.word(pointer + p1.SYNC_AFC_PRIO_OFF, priority)
        return l1_tests.run_selector(vm, fps)[0]

    def test_balanced_and_af_follow_a_sync_clone(self):
        self.assertEqual(self.select(0x017CFF78, 0), 1)
        self.assertEqual(self.select(0x017CFF78, 2), 1)

    def test_release_stays_on_m4_fast_path_for_a_sync_clone(self):
        self.assertEqual(self.select(0x017CFF78, 1), 2)

if __name__ == '__main__':
    unittest.main()
