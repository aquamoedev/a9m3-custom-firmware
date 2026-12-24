"""Offline acceptance tests for Route 2 + L1 + E1 + C5R + P1 + M4-1D.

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
import lens_route2_replay as t
import test_lens_afc_route2_l1 as l1_tests
import test_lens_afc_route2_e1 as e1_tests
import test_lens_afc_route2_c5r as c5r_tests


def _setup_m4_e2e_vm(image: bytes, ident: int, prio: int, now_us: int = 5000000):
    """Initialize real captured lens state + M=4 active queue/VD timing structures."""
    vm = t.setup(image, ident)
    # Clean 1D ring 0x013B5128 -> 0x01BCB1B2 (8 slots x 15 bytes)
    vm.u.mem_write(0x013B5128, bytes([0, 0, 8, 0]) + struct.pack('<I', 0x01BCB1B2))
    vm.u.mem_write(0x01BCB1B2, bytes(8 * 15))
    vm.byte(0x01BCB182, 0)
    vm.byte(0x01BCB183, 0)
    vm.byte(0x01BCB185, 0)
    vm.byte(0x01BD0D96, 0)  # B27360 1D TX unblocked
    vm.byte(0x01BCAF9D, 0)  # AD2C1C pass
    vm.byte(0x01BCB297, 0)  # diag trace off
    vm.byte(m41d.B1D_BLK_ADDR, 0)
    vm.word(m41d.MODE_ADDR, 4)
    vm.word(p1.SYNC_AFC_PRIO_ADDR, prio)
    vm.word(t.SYNC + 0x1E18, 8)  # 120 fps

    # Double-buffered M=4 focus queue at 0x01AA0478
    vm.u.mem_write(0x01AA0478, bytes(0x90))
    vm.word(0x01AA0478 + 0x80, 0x01AA0478)
    vm.word(0x01AA0478 + 0x84, 0x01AA04B8)

    # Empty 0x01AA0504 ring buffer (+0x10=0, +0x14=-1)
    vm.u.mem_write(0x01AA0504, bytes(0xF0))
    vm.word(0x01AA0504 + 0x00, 0x01AA0540)
    vm.word(0x01AA0504 + 0x04, 8)
    vm.word(0x01AA0504 + 0x10, 0)
    vm.word(0x01AA0504 + 0x14, 0xFFFFFFFF)
    vm.word(0x01AA0504 + 0x18, 0xFFFFFFFF)
    vm.word(0x01AA0504 + 0x28, 0x01AA0540)

    # VD timing struct at 0x01AAF610 (B286E4): selector=0 -> active slot +0x14
    vm.u.mem_write(0x01AAF610, bytes(0x30))
    vm.word(0x01AAF610 + 0x28, 0)
    vm.word(0x01AAF610 + 0x14 + 0x04, now_us)
    vm.word(0x01AAF610 + 0x14 + 0x0C, 8333)

    # Staged/active VD batch buffers & channel-3 dispatcher vtable (0x004357F5)
    vm.u.mem_write(0x017AD790, bytes(0x80))
    vm.word(0x01AAF564 + 0x0C, 0x01AA0420)
    vm.word(0x01AA0420 + 0x00, 0)
    vm.word(0x01AA0420 + 0x04, 0x00AF0FAF)
    vm.word(0x01AA0420 + 0x08, 0)
    vm.word(0x01AA0420 + 0x0C, 0x004357F5)
    vm.word(0x01AA07F4, 0x00A186D1)
    vm.word(0x01AA07F8, 0x00A186DF)

    tx_buf = 0x02160000
    vm.u.mem_write(tx_buf, bytes(0x80))
    state = {'clock': now_us, 'tx': [], 'forbidden': [], 'cb_a93858': 0, 'unsub': []}

    # True OS/RTOS semaphore syscalls & logging boundaries only
    for pc in (
        0x648F38, 0x644D0C, 0x645164, 0x644E5C, 0x645244, 0x63C790, 0x640580,
        0xBDF3E2, 0xB0B218, 0xB0B262, 0xB0B2CA, 0xB0B246, 0xAE864C, 0x431158,
        0xB2B11E, 0xA93A52, 0xB2B1A6, 0x411AB0, 0xA97FEA, 0xA92F54,
        0xB26DF2, 0xB26EFE,
    ):
        vm.boundaries[pc] = lambda v: v.ret(0)
    vm.boundaries[0x803750] = lambda v: v.ret(state['clock'])
    vm.boundaries[0xA254F0] = lambda v: v.ret(28)  # F2.8
    vm.boundaries[0xA93858] = lambda v: (state.__setitem__('cb_a93858', state['cb_a93858'] + 1), v.ret(0))
    vm.boundaries[0x40CC6C] = lambda v: (
        state['unsub'].append((v.u.reg_read(a.UC_ARM_REG_R0), v.u.reg_read(a.UC_ARM_REG_R1))),
        v.ret(0),
    )
    vm.boundaries[0xB26EFA] = lambda v: v.ret(tx_buf)
    vm.boundaries[0xB26F10] = lambda v: (
        state['tx'].append(v.read(tx_buf, v.u.reg_read(a.UC_ARM_REG_R0)).hex()),
        v.ret(0),
    )
    # Forbidden paths: undeclared 0x43 / 0x6B builders & blocking FocusWait
    vm.boundaries[0x435E90] = lambda v: (state['forbidden'].append('cmd_0x43'), v.ret(0))
    vm.boundaries[0xAF3322] = lambda v: (state['forbidden'].append('cmd_0x6B'), v.ret(0))
    vm.boundaries[0xB18C32] = lambda v: (state['forbidden'].append('FocusWait'), v.ret(0))
    return vm, state, tx_buf


class Route2M41DTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = r2.BASE_FILE.read_bytes()
        (cls.image, cls.p1_img, cls.c5r_img, cls.e1_img, cls.l1_img, cls.route2,
         cls.sections, cls.all_spans, cls.m41d_spans) = m41d.assemble_m41d(cls.base)

    def test_exact_match_with_stage7c_evidence_and_layout(self):
        ev_path = ROOT / 'build/af22-m41d/m41d_audit_evidence.json'
        self.assertTrue(ev_path.exists(), f'missing Stage 7C evidence: {ev_path}')
        ev = json.loads(ev_path.read_text(encoding='utf-8'))
        self.assertEqual(ev['base_p1_sha256'], m41d.P1_SHA)
        self.assertEqual(ev['candidate_m41d_sha256'], m41d.M41D_SHA)
        self.assertEqual(r2.sha(self.image), m41d.M41D_SHA)

        layout = ev['layout']
        for name, va in (
            ('M41D_GUARD', m41d.M41D_GUARD),
            ('M41D_A92512', m41d.M41D_A92512),
            ('M41D_AF65F4', m41d.M41D_AF65F4),
        ):
            info = layout[name]
            self.assertEqual(int(info['va'], 16), va)
            expected = bytes.fromhex(info['hex'])
            self.assertEqual(len(expected), info['len'])
            self.assertEqual(r2.at(self.image, va, len(expected)), expected, f'mismatch at {name}')

        for name, va in (('SITE_A92512', m41d.SITE_A92512), ('SITE_AF65F4', m41d.SITE_AF65F4)):
            info = layout[name]
            self.assertEqual(int(info['va'], 16), va)
            self.assertEqual(r2.at(self.p1_img, va, 4).hex(), info['orig'])
            self.assertEqual(r2.at(self.image, va, 4).hex(), info['new'])

    def test_layout_rollback_and_solid_boot_tables(self):
        with self.assertRaises(ValueError):
            m41d.build(m41d.DEFAULT)
        with self.assertRaises(ValueError):
            m41d.build(ROOT / 'invalid', acknowledge_experimental=True)

        self.assertEqual(len(self.image), r2.SIZE)
        self.assertEqual(self.image[r2.ID_POS:r2.ID_POS + 16], bytes.fromhex(r2.PAIR_ID))

        # Exact inverse back to P1 using only M4-1D spans
        restored_p1 = bytearray(self.image)
        for lo, hi, _ in self.m41d_spans:
            restored_p1[lo - r2.BASE:hi - r2.BASE] = r2.at(self.p1_img, lo, hi - lo)
        self.assertEqual(bytes(restored_p1), self.p1_img)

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

        # Packaged build & 3-sector rollback to P1
        out = m41d.OUT_ROOT / ('verify-' + uuid4().hex)
        meta = m41d.build(out, acknowledge_experimental=True)
        self.addCleanup(shutil.rmtree, out)
        self.assertFalse(meta['hardware_ready'])
        self.assertEqual(meta['camera_writes'], 0)
        self.assertEqual(meta['overlay_sha256'], m41d.M41D_SHA)
        self.assertEqual(meta['m41d_added_rx_bytes'], 158)
        self.assertEqual(meta['changed_bytes_vs_p1'], 162)
        self.assertEqual(meta['rx_page_blank_tail_bytes'], 226)
        self.assertEqual([s['ospi'] for s in meta['sectors_vs_p1']], ['0x211000', '0xb8a000', '0xbee000'])

        raw = bytearray((out / 'cpapp-b.ospi-bswap16.bin').read_bytes())
        for item in meta['sectors_vs_p1']:
            sec = int(item['ospi'], 0)
            pos = sec - r2.OSPI
            self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['after'])
            raw[pos:pos + 4096] = (out / f'rollback-p1/nor_{sec:08x}.bin').read_bytes()
            self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['before'])
        self.assertEqual(r2.swap16(bytes(raw)), self.p1_img)

    def test_gm_zero_diff_and_existing_stages_intact(self):
        # GM 100 Macro: bit-for-bit zero difference across 4 rates x 3 priorities x 3 APSR flags
        for fps in (15, 30, 60, 120):
            for prio in (0, 1, 2):
                for flags in (0x00000000, 0xA80A0000, 0xF80F0000):
                    vm_p1 = t.setup(self.p1_img, t.GM)
                    vm_m4 = t.setup(self.image, t.GM)
                    vm_p1.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    vm_m4.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    self.assertEqual(
                        l1_tests.run_selector(vm_m4, fps, flags=flags),
                        l1_tests.run_selector(vm_p1, fps, flags=flags),
                        f'GM selector diff at {fps} fps prio={prio} flags={flags:#x}',
                    )
                    vm_m4.word(m41d.MODE_ADDR, 4)
                    vm_m4.word(t.SYNC + 0x1E18, 8)
                    self.assertEqual(vm_m4.run(m41d.M41D_A92512), vm_p1.run(m41d.ORIG_A92512_CALLEE))
                    self.assertEqual(vm_m4.run(m41d.M41D_AF65F4), vm_p1.run(m41d.ORIG_AF65F4_CALLEE))

        # Sigma & Samyang selector (L1/P1) must remain identical to P1 across all 4 rates x 3 priorities
        for ident in (t.SIG, t.SAM):
            for fps in (15, 30, 60, 120):
                for prio in (0, 1, 2):
                    vm_p1 = t.setup(self.p1_img, ident)
                    vm_m4 = t.setup(self.image, ident)
                    vm_p1.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    vm_m4.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    self.assertEqual(
                        l1_tests.run_selector(vm_m4, fps),
                        l1_tests.run_selector(vm_p1, fps),
                        f'selector diff for {ident:#x} @ {fps} fps prio={prio}',
                    )

        # E1 end-gate and C5R time/send hooks remain identical to P1
        for ident in (t.GM, t.SIG, t.SAM):
            for fps in (15, 30, 60, 120):
                self.assertEqual(
                    e1_tests.run_end_gate(t.setup(self.image, ident), fps),
                    e1_tests.run_end_gate(t.setup(self.p1_img, ident), fps),
                )
        for ident in (t.GM, t.SIG):
            for fps in (60, 120):
                self.assertEqual(
                    c5r_tests.run_time_site(t.setup(self.image, ident), fps),
                    c5r_tests.run_time_site(t.setup(self.p1_img, ident), fps),
                )
                self.assertEqual(
                    c5r_tests.run_send_site(t.setup(self.image, ident), fps),
                    c5r_tests.run_send_site(t.setup(self.p1_img, ident), fps),
                )

    def test_guard_negative_matrix_and_65536_lens_id_exhaust(self):
        def run_guard(**ov):
            vm = t.setup(self.image, ov.get('ident', t.SIG))
            vm.word(0x013B7760, ov.get('present', 1))
            if not ov.get('lif_valid', True):
                vm.word(0x01AAF528, 0)
            for key, off in (('bl1d', 0x1D), ('bl34', 0x34), ('bl43', 0x43), ('bl4a', 0x4A), ('bl6b', 0x6B)):
                if key in ov:
                    vm.byte(t.BL + off, ov[key])
            vm.word(m41d.S0_ADDR + 0x10, ov.get('s0_10', 4))
            vm.byte(m41d.B1D_BLK_ADDR, ov.get('b1d_blk', 0))
            vm.word(m41d.MODE_ADDR, ov.get('M', 4))
            vm.word(p1.SYNC_PTR_ADDR, ov.get('sync_ptr', p1.SYNC_MAIN_ADDR))
            vm.word(t.SYNC + 0x7D4, ov.get('af_mode', 3))
            vm.word(p1.SYNC_AFC_PRIO_ADDR, ov.get('prio', 2))
            vm.word(t.SYNC + 0x1E18, ov.get('cadence', 8))
            return vm.run(m41d.M41D_GUARD)

        cases = [
            ('GM_807D', dict(ident=t.GM), 0),
            ('SIG_M4_Bal_120', dict(ident=t.SIG, M=4, prio=2, cadence=8), 1),
            ('SIG_M4_Rel_120', dict(ident=t.SIG, M=4, prio=1, cadence=8), 1),
            ('SIG_M4_Bal_60', dict(ident=t.SIG, M=4, prio=2, cadence=16), 1),
            ('SAM_M4_Bal_120', dict(ident=t.SAM, M=4, prio=2, cadence=8), 1),
            ('SAM_M4_Rel_60', dict(ident=t.SAM, M=4, prio=1, cadence=16), 1),
            ('SIG_M3_Bal_120', dict(ident=t.SIG, M=3, prio=2, cadence=8), 1),
            ('SIG_AF_prio0', dict(ident=t.SIG, M=4, prio=0, cadence=8), 0),
            ('SIG_bad_prio3', dict(ident=t.SIG, M=4, prio=3, cadence=8), 0),
            ('SIG_bad_prioFF', dict(ident=t.SIG, M=4, prio=0xFF, cadence=8), 0),
            ('SIG_M1', dict(ident=t.SIG, M=1, prio=2, cadence=8), 0),
            ('SIG_M0_idle', dict(ident=t.SIG, M=0, prio=2, cadence=8), 0),
            ('SIG_M2_init', dict(ident=t.SIG, M=2, prio=2, cadence=8), 0),
            ('SIG_M5_teardown', dict(ident=t.SIG, M=5, prio=2, cadence=8), 0),
            ('SIG_M7_stop', dict(ident=t.SIG, M=7, prio=2, cadence=8), 0),
            ('SIG_30fps', dict(ident=t.SIG, M=4, prio=2, cadence=33), 0),
            ('SIG_15fps', dict(ident=t.SIG, M=4, prio=2, cadence=66), 0),
            ('SIG_AFS', dict(ident=t.SIG, M=4, prio=2, af_mode=1), 0),
            ('SIG_absent', dict(ident=t.SIG, present=0), 0),
            ('SIG_null_LIF', dict(ident=t.SIG, lif_valid=False), 0),
            ('SIG_no_BL1D', dict(ident=t.SIG, bl1d=0), 0),
            ('SIG_has_BL43', dict(ident=t.SIG, bl43=1), 0),
            ('SIG_has_BL4A', dict(ident=t.SIG, bl4a=1), 0),
            ('SIG_has_BL6B', dict(ident=t.SIG, bl6b=1), 0),
            ('SIG_S0_state5', dict(ident=t.SIG, s0_10=5), 0),
            ('SIG_1D_blocked', dict(ident=t.SIG, b1d_blk=1), 0),
            ('SIG_bad_sync_0', dict(ident=t.SIG, sync_ptr=0), 0),
            ('SIG_bad_sync_alt', dict(ident=t.SIG, sync_ptr=0x017CFF78), 0),
            ('SIG_bad_sync_dead', dict(ident=t.SIG, sync_ptr=0xDEADBEEF), 0),
        ]
        for label, kw, expected in cases:
            self.assertEqual(run_guard(**kw), expected, f'guard mismatch on {label}')

        # Adversarial 65,536 lens ID sweep across priorities 0, 1, 2
        for prio, expected in ((0, []), (1, list(l1.ALLOWED_IDS)), (2, list(l1.ALLOWED_IDS))):
            vm = t.setup(self.image, t.SIG)
            vm.word(m41d.MODE_ADDR, 4)
            vm.word(p1.SYNC_AFC_PRIO_ADDR, prio)
            vm.word(t.SYNC + 0x1E18, 8)
            vm.byte(m41d.B1D_BLK_ADDR, 0)
            accepted = []
            for ident in range(0x10000):
                vm.u.mem_write(t.LIF + 0x2B, struct.pack('<H', ident))
                vm.byte(0x01BD1328, 1)
                if vm.run(m41d.M41D_GUARD) == 1:
                    accepted.append(ident)
            self.assertEqual(accepted, expected, f'65536 ID sweep mismatch for prio={prio}')

    def test_real_bytes_e2e_10frame_coalesce_coexist_and_teardown(self):
        # 1. Full 10-frame 120 fps closed-loop + 0x35/0x3E coexistence + teardown on real assembled bytes
        seq = [
            (3, 8600), (3, 8480), (3, 8320), (3, 8100),  # pull-back
            (3, 8050), (3, 8180), (3, 8360), (3, 8550),  # reversal + push-forward
            (0, 8550), (0, 8550),                        # stationary HOLD
        ]
        for ident in (t.SIG, t.SAM):
            for prio in (2, 1, 0):
                now_us = 5000000
                vm, st, tx_buf = _setup_m4_e2e_vm(self.image, ident, prio, now_us=now_us)
                aa_out = 0x02158000
                cur_cmd = [3, 8600]

                def mock_aa9(v):
                    v.u.mem_write(aa_out, bytes(0x40))
                    v.word(aa_out + 0x00, cur_cmd[0])
                    v.word(aa_out + 0x08, cur_cmd[1])
                    v.ret(aa_out)

                vm.boundaries[0xAA9FA6] = mock_aa9
                sl = 0x01A136E0
                pkt35, pkt3e = 0x02159000, 0x02159020
                vm.u.mem_write(pkt35, bytes([0x35, 0, 0, 0]))
                vm.u.mem_write(pkt3e, bytes([0x3E, 0x12, 0x34, 0]))

                for i, (tp, pos) in enumerate(seq):
                    t_us = now_us + i * 8333
                    vm.word(0x01AAF610 + 0x14 + 0x04, t_us)
                    cur_cmd[0], cur_cmd[1] = tp, pos
                    vm.u.mem_write(sl, bytes(0x40))
                    vm.byte(sl, 1)
                    vm.word(sl + 8, t_us + 4166)
                    vm.word(sl + 0x10, 0x00A5D995)
                    vm.byte(sl + 0x29, 1)
                    if i == 3:
                        ptrs = [pkt35] + ([pkt3e] if ident == t.SIG else [])
                        vm.word(0x017AD790, 0x017AD798)
                        vm.byte(0x017AD794, len(ptrs))
                        for idx, pa in enumerate(ptrs):
                            vm.word(0x017AD798 + idx * 4, pa)
                    st['clock'] = t_us + 100
                    vm.run(0x00A924C6, sl, count=100000)
                    self.assertIn(m41d.M41D_A92512, vm.trace)
                    st['clock'] = t_us + 200
                    vm.run(0x00AF65D6, 1, 0, count=100000)
                    self.assertIn(m41d.M41D_AF65F4, vm.trace)
                    vm.u.reg_write(a.UC_ARM_REG_SP, 0x02080000)
                    vm.u.reg_write(a.UC_ARM_REG_LR, 0x00100001)
                    vm.u.emu_start(0x00451CA0 | 1, 0x00451D06, count=100000)

                # Teardown M=4 -> 7 -> 0
                vm.word(m41d.MODE_ADDR, 7)
                vm.run(0x00AF6588, 0, count=100000)
                vm.run(0x00AF0EE8, count=100000)

                self.assertEqual(st['forbidden'], [])
                self.assertEqual(vm.read(0x013B5128 + 3, 1)[0], 0)
                self.assertEqual(vm.read(0x01BCB182, 1)[0], 0)
                self.assertEqual(st['unsub'], [(0x00A9241D, 0)])

                if prio in (1, 2):
                    self.assertEqual(vm.read(0x01BCB185, 1)[0], 8)
                    self.assertEqual(st['cb_a93858'], 10)
                    expected_f3 = '35003e12340000000000001da41f0000' if ident == t.SIG else '35001da41f0000'
                    self.assertEqual(st['tx'][3], expected_f3)
                    self.assertEqual(st['tx'][0], '1d98210000')
                    self.assertEqual(st['tx'][7], '1d66210000')
                    self.assertEqual(st['tx'][8], '')
                    self.assertEqual(st['tx'][9], '')
                else:
                    self.assertEqual(vm.read(0x01BCB185, 1)[0], 0)
                    self.assertEqual(st['cb_a93858'], 0)
                    for i, pkt in enumerate(st['tx']):
                        if i == 3:
                            self.assertEqual(pkt, '35003e1234000000000000' if ident == t.SIG else '3500')
                        else:
                            self.assertEqual(pkt, '')

        # 2. Verify type=2 relative step coalescing (0x00435A96) and type=1 speed mode on both lenses
        for ident in (t.SIG, t.SAM):
            # type=2 coalescing: 2 x 120 -> 240 (0x00F0), flags=0x2E
            now_us = 5000000
            vm, st, _ = _setup_m4_e2e_vm(self.image, ident, 2, now_us=now_us)
            aa_out = 0x02158000
            vm.u.mem_write(aa_out, bytes(0x40))
            vm.word(aa_out + 0x00, 2)
            vm.word(aa_out + 0x08, 120)
            vm.u.mem_write(aa_out + 0x1C, struct.pack('<H', 5))

            def mock_aa9_t2(v):
                v.word(v.u.reg_read(a.UC_ARM_REG_R1), 0)
                v.byte(v.u.reg_read(a.UC_ARM_REG_R2), 1)
                v.word(v.u.reg_read(a.UC_ARM_REG_R3), now_us + 50000)
                v.ret(aa_out)

            vm.boundaries[0xAA9FA6] = mock_aa9_t2
            sl = 0x01A136E0
            vm.u.mem_write(sl, bytes(0x40))
            vm.byte(sl, 1)
            vm.word(sl + 8, now_us + 4166)
            vm.word(sl + 0x10, 0x00A5D995)
            vm.word(sl + 0x24, now_us)
            vm.byte(sl + 0x29, 1)
            st['clock'] = now_us + 100
            vm.run(0x00A924C6, sl, count=100000)
            st['clock'] = now_us + 200
            vm.run(0x00AF65D6, 1, 0, count=100000)
            vm.run(0x00AF65D6, 1, 0, count=100000)
            self.assertEqual(vm.read(0x013B5128 + 3, 1)[0], 2)
            vm.u.reg_write(a.UC_ARM_REG_SP, 0x02080000)
            vm.u.reg_write(a.UC_ARM_REG_LR, 0x00100001)
            vm.u.emu_start(0x00451CA0 | 1, 0x00451D06, count=100000)
            self.assertEqual(st['tx'], ['1df000002e'])
            self.assertEqual(st['forbidden'], [])

            # type=1 speed mode: 300 (0x012C), flags=0x03
            vm1, st1, _ = _setup_m4_e2e_vm(self.image, ident, 2, now_us=now_us)
            vm1.u.mem_write(aa_out, bytes(0x40))
            vm1.word(aa_out + 0x00, 1)
            vm1.u.mem_write(aa_out + 0x0C, struct.pack('<H', 300))
            vm1.boundaries[0xAA9FA6] = lambda v: v.ret(aa_out)
            vm1.u.mem_write(sl, bytes(0x40))
            vm1.byte(sl, 1)
            vm1.word(sl + 8, now_us + 4166)
            vm1.word(sl + 0x10, 0x00A5D995)
            vm1.byte(sl + 0x29, 1)
            st1['clock'] = now_us + 100
            vm1.run(0x00A924C6, sl, count=100000)
            st1['clock'] = now_us + 200
            vm1.run(0x00AF65D6, 1, 0, count=100000)
            vm1.u.reg_write(a.UC_ARM_REG_SP, 0x02080000)
            vm1.u.reg_write(a.UC_ARM_REG_LR, 0x00100001)
            vm1.u.emu_start(0x00451CA0 | 1, 0x00451D06, count=100000)
            self.assertEqual(st1['tx'], ['1d2c010003'])
            self.assertEqual(st1['forbidden'], [])


if __name__ == '__main__':
    unittest.main()
