"""Offline acceptance tests for Route 2 + L1 + E1 + C5R + P1 (AF-C priority split).

No device I/O, no sampling, no camera writes.
"""
import json
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [
    str(ROOT / 'tools'),
    str(ROOT / 'tests'),
    str(ROOT / 'build/af15-sim'),
    str(ROOT / 'build/af16-mode1'),
    str(ROOT / 'build/af17-evt4'),
    str(ROOT / 'build/af18-speed'),
    str(ROOT / 'build/af19-prio'),
]

import audit_boot_page_tables as boot
import build_lens_afc_route2 as r2
import build_lens_afc_route2_l1 as l1
import build_lens_afc_route2_e1 as e1
import build_lens_afc_route2_c5r as c5r
import build_lens_afc_route2_p1 as p1
import lens_route2_replay as t
import test_lens_afc_route2_l1 as l1_tests
import test_lens_afc_route2_e1 as e1_tests
import test_lens_afc_route2_c5r as c5r_tests


class Route2P1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = r2.BASE_FILE.read_bytes()
        (cls.image, cls.c5r_img, cls.e1_img, cls.l1_img, cls.route2,
         cls.sections, cls.all_spans, cls.p1_spans) = p1.assemble_p1(cls.base)

    def test_exact_match_with_stage6_base19_and_layout(self):
        import base19
        expected_blocks = base19.blocks19('P1')
        self.assertEqual(set(expected_blocks), {p1.SITE_L1_CALL, p1.P1_PRIO_GUARD})
        for addr, code in expected_blocks.items():
            actual = r2.at(self.image, addr, len(code))
            self.assertEqual(actual, code, f'byte mismatch vs Stage 6 base19.py at {addr:#x}')

        layout = json.loads((ROOT / 'build/af19-prio/layout.json').read_text(encoding='utf-8'))['P1']
        self.assertEqual(layout['sha'], p1.P1_SHA)
        self.assertEqual(r2.sha(self.image), p1.P1_SHA)
        for addr_s, info in layout['blocks'].items():
            addr = int(addr_s, 16)
            expected = bytes.fromhex(info['new'])
            self.assertEqual(len(expected), info['length'])
            self.assertEqual(r2.at(self.image, addr, len(expected)), expected,
                             f'byte mismatch vs layout.json at {addr_s}')

    def test_layout_rollback_and_solid_boot_tables(self):
        with self.assertRaises(ValueError):
            p1.build(p1.DEFAULT)
        with self.assertRaises(ValueError):
            p1.build(ROOT / 'invalid', acknowledge_experimental=True)

        self.assertEqual(len(self.image), r2.SIZE)
        self.assertEqual(self.image[r2.ID_POS:r2.ID_POS + 16], bytes.fromhex(r2.PAIR_ID))

        # Exact inverse back to C5R using only P1 spans
        restored_c5r = bytearray(self.image)
        for lo, hi, _ in self.p1_spans:
            restored_c5r[lo - r2.BASE:hi - r2.BASE] = r2.at(self.c5r_img, lo, hi - lo)
        self.assertEqual(bytes(restored_c5r), self.c5r_img)

        # SOLID boot page tables in BOTH modes (0 and 1)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / 'cp').mkdir()
            (folder / 'cp/cpapp-b.bin').write_bytes(self.image)
            (folder / 'build-manifest.json').write_text(
                json.dumps({'cpapp': {'sha256_out': r2.sha(self.image)}})
            )
            boot.run(folder)
        for mode in (0, 1):
            before = boot.build(self.base, mode, True)
            after = boot.build(self.image, mode, True)
            self.assertEqual(before[:5], after[:5])
            for page in (*boot.RX, *boot.RW):
                self.assertEqual(before[6](page), after[6](page))
            self.assertEqual(after[6](r2.PAGE), 0xD021163E if mode else 0x11963E)

        # Packaged build & single-sector rollback to C5R
        out = p1.OUT_ROOT / ('verify-' + uuid4().hex)
        meta = p1.build(out, acknowledge_experimental=True)
        self.addCleanup(shutil.rmtree, out)
        self.assertFalse(meta['hardware_ready'])
        self.assertEqual(meta['overlay_sha256'], p1.P1_SHA)
        self.assertEqual(meta['p1_added_rx_bytes'], 50)
        self.assertEqual(meta['changed_bytes_vs_c5r'], 48)
        self.assertEqual(meta['rx_page_blank_tail_bytes'], 398)
        self.assertEqual([s['ospi'] for s in meta['sectors_vs_c5r']], ['0x211000'])

        raw = bytearray((out / 'cpapp-b.ospi-bswap16.bin').read_bytes())
        for item in meta['sectors_vs_c5r']:
            sec = int(item['ospi'], 0)
            pos = sec - r2.OSPI
            self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['after'])
            raw[pos:pos + 4096] = (out / f'rollback-c5r/nor_{sec:08x}.bin').read_bytes()
            self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['before'])
        self.assertEqual(r2.swap16(bytes(raw)), self.c5r_img)

    def test_priority_split_and_gm_zero_diff(self):
        # GM 100 Macro: bit-for-bit zero difference across all 4 rates x 3 priorities x 3 CPSR masks
        for fps in (15, 30, 60, 120):
            for prio in (0, 1, 2):
                for flags in (0x00000000, 0xA80A0000, 0xF80F0000):
                    vm_c5 = t.setup(self.c5r_img, t.GM)
                    vm_p1 = t.setup(self.image, t.GM)
                    vm_c5.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    vm_p1.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    self.assertEqual(
                        l1_tests.run_selector(vm_p1, fps, flags=flags),
                        l1_tests.run_selector(vm_c5, fps, flags=flags),
                        f'GM diff at {fps} fps prio={prio} flags={flags:#x}',
                    )

        # Sigma 0xC583 & Samyang 0xC932 priority split
        for ident in (t.SIG, t.SAM):
            for fps in (15, 30, 60, 120):
                for prio in (0, 1, 2):
                    vm_p1 = t.setup(self.image, ident)
                    vm_p1.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    res_p1 = l1_tests.run_selector(vm_p1, fps)

                    if fps in (15, 30) or prio == 0:
                        # 15/30 fps (all priorities) or 60/120 AF (prio=0) -> matches C5R (Mode 1, r0=1)
                        vm_c5 = t.setup(self.c5r_img, ident)
                        vm_c5.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                        res_c5 = l1_tests.run_selector(vm_c5, fps)
                        self.assertEqual(res_p1, res_c5,
                                         f'P1 should match C5R for {ident:#x} @ {fps} fps prio={prio}')
                        self.assertEqual(res_p1[0], 1)
                    else:
                        # 60/120 fps Release (1) or Balanced (2) -> matches Route 2 (fast branch, r0=2)
                        vm_r2 = t.setup(self.route2, ident)
                        vm_r2.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                        res_r2 = l1_tests.run_selector(vm_r2, fps)
                        self.assertEqual(res_p1, res_r2,
                                         f'P1 should match Route 2 for {ident:#x} @ {fps} fps prio={prio}')
                        self.assertEqual(res_p1[0], 2)

    def test_negative_pointers_priorities_and_65536_lens_id_exhaust(self):
        # Invalid holder pointers & out-of-range priority values must reject safely
        for bad_ptr in (0, 0x017CFF78, 0x017D61F0, 0xDEADBEEF):
            vm = t.setup(self.image, t.SIG)
            t.rate(vm, 3, 120)
            t.gates(vm)
            t.sync_window(vm)
            vm.boundaries = {}
            vm.word(p1.SYNC_AFC_PRIO_ADDR, 0)
            vm.word(p1.SYNC_PTR_ADDR, bad_ptr)
            self.assertEqual(vm.run(p1.P1_PRIO_GUARD), 0, f'bad sync ptr {bad_ptr:#x} must reject')

        for bad_prio in (1, 2, 3, 4, 0xFF, 0xFFFFFFFF):
            vm = t.setup(self.image, t.SIG)
            t.rate(vm, 3, 120)
            t.gates(vm)
            t.sync_window(vm)
            vm.boundaries = {}
            vm.word(p1.SYNC_AFC_PRIO_ADDR, bad_prio)
            self.assertEqual(vm.run(p1.P1_PRIO_GUARD), 0, f'prio {bad_prio:#x} must reject')

        # Exhaustive 65,536 lens ID sweep across priorities 0, 1, 2
        for prio, expected in ((0, list(l1.ALLOWED_IDS)), (1, []), (2, [])):
            vm = t.setup(self.image, t.SIG)
            t.rate(vm, 3, 120)
            t.gates(vm)
            t.sync_window(vm)
            vm.boundaries = {}
            vm.word(p1.SYNC_AFC_PRIO_ADDR, prio)
            accepted = []
            for ident in range(0x10000):
                vm.u.mem_write(t.LIF + 0x2B, struct.pack('<H', ident))
                vm.byte(0x01BD1328, 1)
                if vm.run(p1.P1_PRIO_GUARD) == 1:
                    accepted.append(ident)
            self.assertEqual(accepted, expected, f'65536 ID sweep mismatch for prio={prio}')

    def test_e1_and_c5r_intact_on_p1_image(self):
        for ident in (t.GM, t.SIG, t.SAM):
            for fps in (15, 30, 60, 120):
                vm_c5 = t.setup(self.c5r_img, ident)
                vm_p1 = t.setup(self.image, ident)
                self.assertEqual(
                    e1_tests.run_end_gate(vm_p1, fps),
                    e1_tests.run_end_gate(vm_c5, fps),
                    f'E1 end-gate diverged on P1 for {ident:#x} @ {fps} fps',
                )
        for ident in (t.GM, t.SIG):
            for fps in (60, 120):
                vm_c5t = t.setup(self.c5r_img, ident)
                vm_p1t = t.setup(self.image, ident)
                self.assertEqual(
                    c5r_tests.run_time_site(vm_p1t, fps),
                    c5r_tests.run_time_site(vm_c5t, fps),
                    f'C5R time site diverged on P1 for {ident:#x} @ {fps} fps',
                )
                vm_c5s = t.setup(self.c5r_img, ident)
                vm_p1s = t.setup(self.image, ident)
                self.assertEqual(
                    c5r_tests.run_send_site(vm_p1s, fps),
                    c5r_tests.run_send_site(vm_c5s, fps),
                    f'C5R send site diverged on P1 for {ident:#x} @ {fps} fps',
                )


if __name__ == '__main__':
    unittest.main()
