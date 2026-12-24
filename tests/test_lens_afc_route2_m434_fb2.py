"""Offline acceptance tests for Route 2 + L1 + E1 + C5R + P1 + M4-1D + M4-34 + M4-34-FB + M4-34-FB2.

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

from unicorn import arm_const as a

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
import build_lens_afc_route2_p1 as p1
import build_lens_afc_route2_m41d as m41d
import build_lens_afc_route2_m434 as m434
import build_lens_afc_route2_m434_fb as m4fb
import build_lens_afc_route2_m434_fb2 as m4fb2
import lens_route2_replay as t
import test_lens_afc_route2_l1 as l1_tests
import test_lens_afc_route2_m434 as m434_tests
import test_lens_afc_route2_m434_fb as m4fb_tests


def _set_fifo_indices(vm, wr: int, rd: int):
    vm.byte(m4fb2.TYPE2_FIFO_ADDR + 0x61, wr & 0xF)
    vm.byte(m4fb2.TYPE2_FIFO_ADDR + 0x62, rd & 0xF)


class Route2M434Fb2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = r2.BASE_FILE.read_bytes()
        (cls.image, cls.m4fb_img, cls.m434_img, cls.m41d_img, cls.p1_img,
         cls.c5r_img, cls.e1_img, cls.l1_img, cls.route2, cls.sections,
         cls.all_spans, cls.fb2_spans) = m4fb2.assemble_m434_fb2(cls.base)

    def test_layout_single_sector_rollback_and_solid_boot_tables(self):
        with self.assertRaises(ValueError):
            m4fb2.build(m4fb2.DEFAULT)
        with self.assertRaises(ValueError):
            m4fb2.build(ROOT / 'invalid', acknowledge_experimental=True)

        self.assertEqual(len(self.image), r2.SIZE)
        self.assertEqual(self.image[r2.ID_POS:r2.ID_POS + 16], bytes.fromhex(r2.PAIR_ID))
        self.assertEqual(r2.sha(self.image), m4fb2.M434_FB2_SHA)

        # Exact inverse back to M4-34-FB using only the single 152 B in-place span
        restored = bytearray(self.image)
        for lo, hi, _ in self.fb2_spans:
            restored[lo - r2.BASE:hi - r2.BASE] = r2.at(self.m4fb_img, lo, hi - lo)
        self.assertEqual(bytes(restored), self.m4fb_img)

        # SOLID boot page tables in BOTH modes (0 and 1) remain 100% untouched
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

        # Packaged build & exact 1-sector rollback to M4-34-FB + multi-stage rollback
        out = m4fb2.OUT_ROOT / ('verify-' + uuid4().hex)
        meta = m4fb2.build(out, acknowledge_experimental=True)
        self.addCleanup(shutil.rmtree, out)
        self.assertFalse(meta['hardware_ready'])
        self.assertEqual(meta['camera_writes'], 0)
        self.assertEqual(meta['overlay_sha256'], m4fb2.M434_FB2_SHA)
        self.assertEqual(meta['m434_fb2_added_rx_bytes'], 0)
        self.assertEqual(meta['changed_bytes_vs_m434_fb'], 95)
        self.assertEqual(meta['rx_page_blank_tail_bytes'], 2)
        self.assertEqual([s['ospi'] for s in meta['sectors_vs_m434_fb']], ['0x211000'])

        for prefix, key, target_img in (
            ('rollback-m434-fb', 'sectors_vs_m434_fb', self.m4fb_img),
            ('rollback-m434', 'sectors_vs_m434', self.m434_img),
            ('rollback-p1', 'sectors_vs_p1', self.p1_img),
            ('rollback-90632c7', 'sectors_vs_90632c7', self.base),
        ):
            raw = bytearray((out / 'cpapp-b.ospi-bswap16.bin').read_bytes())
            for item in meta[key]:
                sec = int(item['ospi'], 0)
                pos = sec - r2.OSPI
                self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['after'])
                raw[pos:pos + 4096] = (out / f'{prefix}/nor_{sec:08x}.bin').read_bytes()
                self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['before'])
            self.assertEqual(r2.swap16(bytes(raw)), target_img)

    def test_zero_drop_relative_and_stop_under_odd_vd_and_bus_contention(self):
        """One-shot relative (signed +/-) and stop commands MUST NOT drop on odd_vd or in-flight 0x35/0x3E."""
        for ident in (t.SIG, t.SAM):
            for prio in (2, 1):
                for cadence in (8, 16):
                    # 1. Odd VD + TX DMA busy + Type 2 in-flight -> MUST enqueue via 0x0045242C (not drop!)
                    for label, kw in (
                        ('odd_vd_1', dict(odd_vd=1)),
                        ('s0_21_tx_dma_busy', dict(odd_vd=1, s0_21=1)),
                        ('s0_24_cmd35_inflight', dict(odd_vd=1, s0_24=2)),
                        ('s0_34_type3_inflight', dict(odd_vd=0, s0_34=1)),
                    ):
                        # (a) Negative signed relative (-9 = 0xFFF7)
                        vm, st = m434_tests._setup_m434_transport_vm(
                            self.image, ident, prio=prio, cadence=cadence, s0_16=0, **kw
                        )
                        enq_calls = []
                        orig_enq = m434.TYPE2_ENQUEUE_FN
                        vm.boundaries[orig_enq] = lambda v: (
                            enq_calls.append((v.read(v.u.reg_read(a.UC_ARM_REG_R0), 24),
                                              v.u.reg_read(a.UC_ARM_REG_R1))),
                            v.ret(0),
                        )
                        vm.run(0x00AF3424, (-9) & 0xFFFF, 0, 0, 0)
                        self.assertEqual(st['af12ca'], [], f'{label}: unexpected AF12CA')
                        self.assertEqual(len(enq_calls), 1, f'{label}: relative -9 was dropped!')
                        pkt, cb = enq_calls[0]
                        self.assertEqual(cb, 0)
                        self.assertEqual(pkt[:6], bytes([0x34, 0xF7, 0xFF, 0x00, 0x06, m434.CMD34_BUDGET_MS]))
                        self.assertEqual(pkt[6:], bytes(18))

                        # (b) Positive relative (+40 = 0x0028)
                        enq_calls.clear()
                        vm.run(0x00AF3424, 40, 0, 0, 0)
                        self.assertEqual(len(enq_calls), 1, f'{label}: relative +40 was dropped!')
                        self.assertEqual(enq_calls[0][0][:6], bytes([0x34, 0x28, 0x00, 0x00, 0x06, m434.CMD34_BUDGET_MS]))

                        # (c) Stop / hold (mode=3 -> flags=0x03)
                        enq_calls.clear()
                        vm.run(0x00AF34A6, 6278, 0, 0, 0)
                        self.assertEqual(len(enq_calls), 1, f'{label}: stop command was dropped!')
                        self.assertEqual(enq_calls[0][0][:6], bytes([0x34, 0x86, 0x18, 0x00, 0x03, m434.CMD34_BUDGET_MS]))

                    # 2. Real end-to-end FIFO queuing behind in-flight cmd 0x35 on odd VD, auto-drained on RX!
                    vm, st = m434_tests._setup_m434_transport_vm(
                        self.image, ident, prio=prio, cadence=cadence, s0_16=0, odd_vd=1
                    )
                    vm.boundaries[0x00B21ED0] = lambda v: v.ret(0)
                    p35 = 0x02281000
                    vm.u.mem_write(p35, bytes([0x35, 0x00]))
                    self.assertEqual(vm.run(m434.TYPE2_ENQUEUE_FN, p35, 0x00B21ED1), 0)
                    m434_tests._drain_uart_events(vm, st)
                    self.assertEqual(len(st['tx']), 1)
                    self.assertEqual(st['tx'][0][5:7], bytes([0x35, 0x00]))
                    self.assertEqual(t.word(vm, m434.S0_ADDR + 0x24), 2)

                    # While cmd 0x35 is IN-FLIGHT on ODD VD, one-shot relative -9 arrives!
                    vm.run(0x00AF3424, (-9) & 0xFFFF, 0, 0, 0)
                    # Should be queued (NOT transmitted mid-flight, NOT dropped!)
                    self.assertEqual(len(st['tx']), 1)
                    # Now cmd 0x35 completes -> native RX ISR auto-drains our queued cmd 0x34 (-9)!
                    m434_tests._sim_type2_rx(vm, bytes([0x35]) + bytes(39))
                    m434_tests._drain_uart_events(vm, st)
                    self.assertEqual(len(st['tx']), 2, 'Queued relative cmd 0x34 failed to auto-drain after cmd 0x35 RX!')
                    self.assertEqual(st['tx'][1][5:11], bytes([0x34, 0xF7, 0xFF, 0x00, 0x06, m434.CMD34_BUDGET_MS]))
                    self.assertEqual(t.word(vm, m434.S0_ADDR + 0x3C), 0x34)
                    self.assertEqual(t.word(vm, m434.S0_ADDR + 0x40), 0)
                    # Lens ACKs cmd 0x34 -> cleanly returns to idle!
                    m434_tests._sim_type2_rx(vm, bytes([0x34, 0x00, 0xF7, 0xFF]) + bytes(20))
                    self.assertEqual(t.word(vm, m434.S0_ADDR + 0x24), 0)
                    self.assertEqual(st['b190c8'], [])
                    self.assertEqual(st['errors'], [])

    def test_fifo_depth_limits_wraparound_and_absolute_even_vd_pacing(self):
        """Verify exact modular FIFO depth thresholds (<4 rel/stop, <2 abs) including 16-slot wraparound."""
        # Test wrap-around indices (wr, rd) -> depth = (wr - rd) & 0xF
        for depth, (wr, rd) in (
            (0, (5, 5)),
            (1, (0, 15)),   # wrap-around depth 1
            (2, (1, 15)),   # wrap-around depth 2
            (3, (2, 15)),   # wrap-around depth 3
            (4, (1, 13)),   # wrap-around depth 4
            (7, (3, 12)),   # wrap-around depth 7
        ):
            # (a) Relative move on odd VD: allowed iff depth < 4
            vm, st = m434_tests._setup_m434_transport_vm(self.image, t.SIG, prio=2, s0_16=0, odd_vd=1)
            _set_fifo_indices(vm, wr, rd)
            calls = []
            vm.boundaries[m434.TYPE2_ENQUEUE_FN] = lambda v: (calls.append(1), v.ret(0))
            vm.run(0x00AF3424, (-8) & 0xFFFF, 0, 0, 0)
            self.assertEqual(len(calls), 1 if depth < m4fb2.FIFO_LIMIT_REL else 0, f'rel depth={depth}')

            # (b) Absolute move on even VD: allowed iff depth < 2
            vm2, st2 = m434_tests._setup_m434_transport_vm(self.image, t.SIG, prio=2, s0_16=0, odd_vd=0)
            _set_fifo_indices(vm2, wr, rd)
            calls2 = []
            vm2.boundaries[m434.TYPE2_ENQUEUE_FN] = lambda v: (calls2.append(1), v.ret(0))
            vm2.run(0x00AF3326, 6800, 0, 0, 0)
            self.assertEqual(len(calls2), 1 if depth < m4fb2.FIFO_LIMIT_ABS else 0, f'abs even depth={depth}')

            # (c) Absolute move on odd VD: ALWAYS yields (even when depth == 0) to protect Window 3 cmd 0x35!
            vm3, st3 = m434_tests._setup_m434_transport_vm(self.image, t.SIG, prio=2, s0_16=0, odd_vd=1)
            _set_fifo_indices(vm3, wr, rd)
            calls3 = []
            vm3.boundaries[m434.TYPE2_ENQUEUE_FN] = lambda v: (calls3.append(1), v.ret(0))
            vm3.run(0x00AF3326, 6800, 0, 0, 0)
            self.assertEqual(len(calls3), 0, f'abs odd depth={depth} must always yield')

        # UART closed ([S0+0x15]==0): ALWAYS skips even for relative moves
        vm_c, st_c = m434_tests._setup_m434_transport_vm(self.image, t.SIG, prio=2, s0_16=0, s0_15=0, odd_vd=0)
        calls_c = []
        vm_c.boundaries[m434.TYPE2_ENQUEUE_FN] = lambda v: (calls_c.append(1), v.ret(0))
        vm_c.run(0x00AF3424, (-8) & 0xFFFF, 0, 0, 0)
        self.assertEqual(calls_c, [])
        self.assertEqual(st_c['af12ca'], [])

    def test_gm_zero_diff_negative_fallbacks_and_m434_fb_chain_intact(self):
        # GM 100 Macro: bit-for-bit 0-diff at 0x00435E0C (both abs and rel!) and selector
        for prio in (0, 1, 2):
            vm, st = m434_tests._setup_m434_transport_vm(self.image, t.GM, prio=prio, s0_16=0, odd_vd=1)
            vm.run(0x00435E0C, (-9) & 0xFFFF, 0, 2, 1)
            m434_tests._drain_uart_events(vm, st)
            self.assertEqual(st['tx'], [])
            self.assertEqual(len(st['af12ca']), 1)
            self.assertEqual(st['af12ca'][0][:3], bytes([0x1D, 0xF7, 0xFF]))
            for fps in (15, 30, 60, 120):
                vm_ref = t.setup(self.m4fb_img, t.GM)
                vm_cur = t.setup(self.image, t.GM)
                vm_ref.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                vm_cur.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                self.assertEqual(l1_tests.run_selector(vm_cur, fps), l1_tests.run_selector(vm_ref, fps))

        # All negative fallback conditions MUST tail-call native 0x00AF12CA (zero cmd 0x34 TX)
        for label, ident, kw in (
            ('s0_16_type1_active', t.SIG, dict(prio=2, s0_16=1)),
            ('af_prio_0_untouched', t.SIG, dict(prio=0, s0_16=0)),
            ('bl34_absent_never_forge', t.SIG, dict(prio=2, s0_16=0, bl_34=0)),
            ('mode_M1_untouched', t.SIG, dict(prio=2, mode_m=1, s0_16=0)),
            ('mode_M7_untouched', t.SIG, dict(prio=2, mode_m=7, s0_16=0)),
            ('rate_30fps_untouched', t.SIG, dict(prio=2, cadence=33, s0_16=0)),
            ('rate_15fps_untouched', t.SIG, dict(prio=2, cadence=66, s0_16=0)),
            ('gm_807d_untouched', t.GM, dict(prio=2, s0_16=0)),
        ):
            vm, st = m434_tests._setup_m434_transport_vm(self.image, ident, odd_vd=1, **kw)
            vm.run(0x00AF3424, (-8) & 0xFFFF, 0, 0, 0)
            m434_tests._drain_uart_events(vm, st)
            self.assertEqual(st['tx'], [], f'{label}: unexpected cmd 0x34 TX')
            self.assertEqual(len(st['af12ca']), 1, f'{label}: missing native 0x00AF12CA fallthrough')

        # Verify all 3 M4-34-FB feedback-unblank hooks remain byte-for-byte identical to M4-34-FB
        for va, n in (
            (m4fb.M4FB_3D7A, 70),
            (m4fb.SITE_40D118, 4),
            (m4fb.SITE_40D130, 4),
            (m4fb.SITE_ACF974, 10),
        ):
            self.assertEqual(r2.at(self.image, va, n), r2.at(self.m4fb_img, va, n))

    def test_12vd_oneshot_relative_and_concurrent_35_3e_zero_drop_loop(self):
        """End-to-end 12-VD loop: one-shot relative R=(2, delta) on BOTH odd & even VDs with concurrent 0x35/0x3E."""
        rel_events = {1: -8, 3: -9, 4: -7, 7: -3, 8: +2, 11: -5}  # 4 on odd VDs, 2 on even VDs!
        for ident in (t.SIG, t.SAM):
            vm, st = m434_tests._setup_m434_transport_vm(
                self.image, ident, prio=2, s0_16=0, odd_vd=0, stub_af12ca=False
            )
            vm.boundaries[0x00B21ED0] = lambda v: v.ret(0)
            p35 = 0x02281000
            p3e = 0x02281020
            vm.u.mem_write(p35, bytes([0x35, 0x00]))
            vm.u.mem_write(p3e, bytes([0x3E, 0x12, 0x34, 0, 0, 0, 0, 0, 0]))

            delivered_rel = []
            delivered_35 = 0
            delivered_3e = 0
            tx_cursor = 0

            for vd in range(12):
                odd = vd & 1
                vm.byte(m434.ODD_VD_FLAG_ADDR, odd)
                # Odd VD starts Window 3 cmd 0x35 (+ Window 1 cmd 0x3E on Sigma) FIRST so bus is busy!
                if odd == 1:
                    self.assertEqual(vm.run(m434.TYPE2_ENQUEUE_FN, p35, 0x00B21ED1), 0)
                    if ident == t.SIG:
                        self.assertEqual(vm.run(m434.TYPE2_ENQUEUE_FN, p3e, 0x00B21ED1), 0)
                    m434_tests._drain_uart_events(vm, st)

                # One-shot relative move arrives (often WHILE cmd 0x35/0x3E is in flight on odd VD!)
                if vd in rel_events:
                    vm.run(0x00AF3424, rel_events[vd] & 0xFFFF, 0, 0, 0)
                    m434_tests._drain_uart_events(vm, st)

                # Simulate lens RX ACKs draining every queued Type 2 packet for this VD
                while tx_cursor < len(st['tx']):
                    frm = st['tx'][tx_cursor]
                    tx_cursor += 1
                    cmd = frm[5]
                    if cmd == 0x34:
                        delta = struct.unpack_from('<h', frm, 6)[0]
                        self.assertEqual(frm[9], 0x06)
                        self.assertEqual(frm[10], m434.CMD34_BUDGET_MS)
                        delivered_rel.append((vd, delta))
                        m434_tests._sim_type2_rx(vm, bytes([0x34, 0x00, frm[6], frm[7]]) + bytes(20))
                    elif cmd == 0x35:
                        delivered_35 += 1
                        m434_tests._sim_type2_rx(vm, bytes([0x35]) + bytes(39))
                    elif cmd == 0x3E:
                        delivered_3e += 1
                        m434_tests._sim_type2_rx(vm, bytes([0x3E]) + bytes(15))
                    else:
                        self.fail(f'Unexpected cmd {cmd:#x}')
                    m434_tests._drain_uart_events(vm, st)

            self.assertEqual(delivered_rel, sorted(rel_events.items()), 'ALL 6/6 one-shot relative moves must deliver!')
            self.assertEqual(delivered_35, 6, 'ALL 6/6 odd-VD cmd 0x35 must deliver!')
            self.assertEqual(delivered_3e, 6 if ident == t.SIG else 0)
            self.assertEqual(st['forbidden'], [])
            self.assertEqual(st['b190c8'], [])
            self.assertEqual(st['errors'], [])
            self.assertEqual(t.word(vm, m434.S0_ADDR + 0x24), 0)


if __name__ == '__main__':
    unittest.main()
