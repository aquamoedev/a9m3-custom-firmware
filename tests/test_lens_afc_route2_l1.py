"""Offline acceptance tests for Route 2 + L1 (Mode-1 preservation) candidate.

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
]

import audit_boot_page_tables as boot
import build_lens_afc_route2 as r2
import build_lens_afc_route2_l1 as l1
import lens_route2_replay as t
import test_lens_afc_route2 as r2_tests

FP = 0x01B03048
NOM = {15: 66, 30: 33, 60: 16, 120: 8}
MS = {15: 1, 30: 2, 60: 3, 120: 3}
ALL_REGS = [a.UC_ARM_REG_R0 + k for k in range(13)] + [
    a.UC_ARM_REG_SP, a.UC_ARM_REG_LR, a.UC_ARM_REG_PC, a.UC_ARM_REG_CPSR,
]


def snap(vm):
    return tuple(vm.u.reg_read(k) for k in ALL_REGS)


def run_selector(vm, fps, *, flow=4, c1=0, mode=0, parent_ms=None, afc=3,
                 sync_ms=None, bl34=None, bl43=None, bl4a=None, bl6b=None,
                 flags=0xA80A0000):
    t.rate(vm, MS[fps], fps)
    t.gates(vm)
    sy = t.sync_window(vm)
    assert sy[0] == NOM[fps]
    vm.boundaries = {}
    vm.word(t.P + 0xBEC, flow)
    vm.word(t.P + 0x9F4, NOM[fps] if parent_ms is None else parent_ms)
    vm.byte(FP + 0xC1, c1)
    vm.word(l1.MODE_ADDR, mode)
    vm.word(t.SYNC + 0x7D4, afc)
    if sync_ms is not None:
        vm.word(t.SYNC + 0x1E18, sync_ms)
    if bl34 is not None:
        vm.byte(t.BL + 0x34, bl34)
    if bl43 is not None:
        vm.byte(t.BL + 0x43, bl43)
    if bl4a is not None:
        vm.byte(t.BL + 0x4A, bl4a)
    if bl6b is not None:
        vm.byte(t.BL + 0x6B, bl6b)

    for i in range(13):
        vm.u.reg_write(a.UC_ARM_REG_R0 + i, 0x55AA1000 + i)
    t.regs(vm, sp=t.STACK, r9=t.P, r11=FP, r10=t.P + 32, lr=0x100001)
    vm.u.reg_write(a.UC_ARM_REG_CPSR, (vm.u.reg_read(a.UC_ARM_REG_CPSR) & ~0xF80F0000) | flags)
    vm.trace.clear()
    vm.writes.clear()
    vm.u.emu_start(0x004FAA15, 0x00ADB972, count=1000)
    assert vm.u.reg_read(a.UC_ARM_REG_PC) == 0x00ADB972
    assert vm.u.reg_read(a.UC_ARM_REG_SP) == t.STACK
    assert vm.u.reg_read(a.UC_ARM_REG_LR) == 0x004FAA5F
    assert not vm.writes, f'unexpected memory writes: {vm.writes}'
    return snap(vm)


class Route2L1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = r2.BASE_FILE.read_bytes()
        cls.image, cls.route2, cls.sections, cls.all_spans, cls.l1_spans = l1.assemble_l1(cls.base)

    def test_exact_match_with_stage3_variants(self):
        import variants as va
        expected_blocks = va.blocks('L1')
        self.assertEqual(set(expected_blocks), {l1.SITE, l1.L1_ENTRY, l1.L1_GUARD})
        for addr, code in expected_blocks.items():
            actual = r2.at(self.image, addr, len(code))
            self.assertEqual(actual, code, f'byte mismatch vs Stage 3 variants.py at {addr:#x}')

    def test_image_layout_rollback_and_boot_tables(self):
        with self.assertRaises(ValueError):
            l1.build(l1.DEFAULT)
        with self.assertRaises(ValueError):
            l1.build(ROOT / 'invalid', acknowledge_experimental=True)

        self.assertEqual(len(self.image), r2.SIZE)
        self.assertEqual(self.image[r2.ID_POS:r2.ID_POS + 16], bytes.fromhex(r2.PAIR_ID))
        self.assertEqual(r2.sha(self.route2), r2.OVERLAY_SHA)

        # Verify exact inverse to Route 2 using only L1 spans
        restored_r2 = bytearray(self.image)
        for lo, hi, _ in self.l1_spans:
            restored_r2[lo - r2.BASE:hi - r2.BASE] = r2.at(self.route2, lo, hi - lo)
        self.assertEqual(bytes(restored_r2), self.route2)

        # Verify SOLID boot page tables in BOTH modes (0 and 1), including RX PTE retention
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

        # Verify packaged output & sector-level rollback to both Route 2 and 90632c7
        out = l1.OUT_ROOT / ('verify-' + uuid4().hex)
        meta = l1.build(out, acknowledge_experimental=True)
        self.addCleanup(shutil.rmtree, out)
        self.assertFalse(meta['hardware_ready'])
        self.assertEqual(sum(hi - lo for lo, hi, _ in self.l1_spans), 206)
        self.assertEqual(meta['changed_bytes_vs_route2'], 198)
        self.assertEqual(meta['rx_page_blank_tail_bytes'], 1718)
        self.assertEqual([s['ospi'] for s in meta['sectors_vs_route2']], ['0x211000', '0x5f2000'])

        raw = bytearray((out / 'cpapp-b.ospi-bswap16.bin').read_bytes())
        for item in meta['sectors_vs_route2']:
            sec = int(item['ospi'], 0)
            pos = sec - r2.OSPI
            self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['after'])
            raw[pos:pos + 4096] = (out / f'rollback-route2/nor_{sec:08x}.bin').read_bytes()
            self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['before'])
        self.assertEqual(r2.swap16(bytes(raw)), self.route2)

    def test_gm_zero_diff_and_third_party_mode1_selection(self):
        # GM 100 Macro: bit-for-bit zero difference across all rates & CPSR flags
        for fps in (15, 30, 60, 120):
            for flags in (0x00000000, 0xA80A0000, 0xF80F0000):
                base_vm = t.setup(self.route2, t.GM)
                l1_vm = t.setup(self.image, t.GM)
                s_base = run_selector(base_vm, fps, flags=flags)
                s_l1 = run_selector(l1_vm, fps, flags=flags)
                self.assertEqual(s_l1, s_base, f'GM diff at {fps} fps flags={flags:#x}')
                self.assertEqual(s_l1[0], 2 if fps >= 60 else 1)

        # Sigma 35 DG II & Samyang 35/2.8: 15/30 stay 1, 60/120 flipped 2 -> 1, all other regs/CPSR intact
        for ident in (t.SIG, t.SAM):
            for fps in (15, 30, 60, 120):
                base_vm = t.setup(self.route2, ident)
                l1_vm = t.setup(self.image, ident)
                s_base = run_selector(base_vm, fps)
                s_l1 = run_selector(l1_vm, fps)
                self.assertEqual(s_base[0], 2 if fps >= 60 else 1)
                self.assertEqual(s_l1[0], 1)
                self.assertEqual(s_l1[1:], s_base[1:], f'non-r0 diff for {ident:#x} at {fps} fps')

    def test_negative_guards_and_65536_lens_id_exhaust(self):
        # Negative selector conditions on Sigma 120 fps must fall back to exact native Mode 2
        negatives = [
            dict(flow=3),
            dict(c1=1),
            dict(mode=1),
            dict(mode=7),
            dict(parent_ms=16),
            dict(sync_ms=33),
            dict(afc=1),
            dict(bl34=0),
            dict(bl43=1),
            dict(bl4a=1),
            dict(bl6b=1),
        ]
        for kw in negatives:
            base_vm = t.setup(self.route2, t.SIG)
            l1_vm = t.setup(self.image, t.SIG)
            s_base = run_selector(base_vm, 120, **kw)
            s_l1 = run_selector(l1_vm, 120, **kw)
            self.assertEqual(s_l1, s_base, f'negative guard failed for {kw}')

        # Exhaustive 65,536 lens ID sweep directly through L1_GUARD
        vm = t.setup(self.image, t.SIG)
        t.rate(vm, 3, 120)
        t.gates(vm)
        t.sync_window(vm)
        vm.boundaries = {}
        accepted = []
        for ident in range(0x10000):
            vm.u.mem_write(t.LIF + 0x2B, struct.pack('<H', ident))
            # For non-0xCxxx Sony IDs, B2FDD4 sets [0x1BD1328]=0; even if [0x1BD1328]=1
            # stays forced, L1_GUARD must STILL reject every ID outside {0xC583, 0xC932}.
            vm.byte(0x01BD1328, 1)
            ret = vm.run(l1.L1_GUARD)
            if ret == 1:
                accepted.append(ident)
        self.assertEqual(accepted, list(l1.ALLOWED_IDS))

    def test_all_route2_sites_intact_on_l1_image(self):
        # Verify Route 2's four original sites still behave identically on the L1 image
        for ident in (t.GM, t.SIG, t.SAM):
            vm_r2 = t.setup(self.route2, ident)
            vm_l1 = t.setup(self.image, ident)
            self.assertEqual(vm_l1.run(0xA27BA4, t.CTX), vm_r2.run(0xA27BA4, t.CTX))
            self.assertEqual(vm_l1.run(0xB2FC7C), vm_r2.run(0xB2FC7C))
            for site in (0xB2FCBE, 0xAA4058, 0xA8E2BA):
                vm_r2 = t.setup(self.route2, ident)
                vm_l1 = t.setup(self.image, ident)
                r2_res = r2_tests.probe_site(vm_r2, site)
                l1_res = r2_tests.probe_site(vm_l1, site)
                self.assertEqual(l1_res, r2_res, f'Route 2 site {site:#x} diverged for {ident:#x}')
        # Also probe 0xA27BC2 redirect directly on GM (native continuation to 0xB2F898)
        self.assertEqual(
            r2_tests.probe_site(t.setup(self.image, t.GM), 0xA27BC2),
            r2_tests.probe_site(t.setup(self.route2, t.GM), 0xA27BC2),
        )


if __name__ == '__main__':
    unittest.main()
