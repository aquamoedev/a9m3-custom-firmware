"""Offline acceptance tests for Route 2 + L1 + E1 (BB1F7C slow end-gate).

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

import unicorn as uc
from unicorn import arm_const as a

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [
    str(ROOT / 'tools'),
    str(ROOT / 'tests'),
    str(ROOT / 'build/af15-sim'),
    str(ROOT / 'build/af16-mode1'),
    str(ROOT / 'build/af17-evt4'),
]

import audit_boot_page_tables as boot
import build_lens_afc_route2 as r2
import build_lens_afc_route2_l1 as l1
import build_lens_afc_route2_e1 as e1
import lens_route2_replay as t
import test_lens_afc_route2_l1 as l1_tests

FP = 0x01B03048
NOM = {15: 66, 30: 33, 60: 16, 120: 8}
MS = {15: 1, 30: 2, 60: 3, 120: 3}
ALL_REGS = [a.UC_ARM_REG_R0 + k for k in range(13)] + [
    a.UC_ARM_REG_SP, a.UC_ARM_REG_LR, a.UC_ARM_REG_PC, a.UC_ARM_REG_CPSR,
]


def snap(vm):
    return tuple(vm.u.reg_read(k) for k in ALL_REGS)


def run_end_gate(vm, fps, *, flow=4, c1=0, mode=1, z=0, parent_ms=None,
                 afc=3, sync_ms=None, bl19=None, bl3e=None, h4a=None,
                 flags=0xA80A0000):
    t.rate(vm, MS[fps], fps)
    t.gates(vm)
    sy = t.sync_window(vm)
    assert sy[0] == NOM[fps]
    vm.boundaries = {}
    ctx = t.P + 0x20
    vm.word(t.P + 0xBEC, flow)
    vm.word(t.P + 0x9F4, NOM[fps] if parent_ms is None else parent_ms)
    vm.byte(FP + 0xC1, c1)
    vm.word(l1.MODE_ADDR, mode)
    vm.byte(e1.Z_FLAG_ADDR, z)
    vm.word(t.SYNC + 0x7D4, afc)
    if sync_ms is not None:
        vm.word(t.SYNC + 0x1E18, sync_ms)
    if bl19 is not None:
        vm.byte(t.BL + 0x19, bl19)
    if bl3e is not None:
        vm.byte(t.BL + 0x3E, bl3e)
    if h4a is not None:
        vm.byte(e1.H_4A_ADDR, h4a)

    for i in range(13):
        vm.u.reg_write(a.UC_ARM_REG_R0 + i, 0x66BB2000 + i)
    t.regs(vm, r0=ctx, r5=t.P, r4=ctx, sp=t.STACK, lr=0x100001)
    vm.u.reg_write(a.UC_ARM_REG_CPSR, (vm.u.reg_read(a.UC_ARM_REG_CPSR) & ~0xF80F0000) | flags)
    vm.trace.clear()
    vm.writes.clear()

    hit = []

    def stop_on_target(cpu, address, size, _):
        if address in (e1.ORIG_FAST_END, e1.SLOW_END):
            hit.append(address)
            cpu.emu_stop()

    hk = vm.u.hook_add(uc.UC_HOOK_CODE, stop_on_target)
    try:
        vm.u.emu_start(e1.SITE_END | 1, 0, count=1000)
    finally:
        vm.u.hook_del(hk)
    assert len(hit) == 1, f'did not reach fast/slow target: pc={vm.u.reg_read(a.UC_ARM_REG_PC):#x}'
    assert vm.u.reg_read(a.UC_ARM_REG_SP) == t.STACK
    assert vm.u.reg_read(a.UC_ARM_REG_LR) == (e1.SITE_END + 4) | 1
    assert not vm.writes, f'unexpected memory writes: {vm.writes}'
    return hit[0], snap(vm)


class Route2E1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = r2.BASE_FILE.read_bytes()
        cls.image, cls.l1_img, cls.route2, cls.sections, cls.all_spans, cls.e1_spans = e1.assemble_e1(cls.base)

    def test_exact_match_with_stage4_evt17(self):
        import evt17
        expected_blocks = evt17.blocks17('E1')
        self.assertEqual(set(expected_blocks), {e1.SITE_END, e1.E_GUARD, e1.E_END_WRAP})
        for addr, code in expected_blocks.items():
            actual = r2.at(self.image, addr, len(code))
            self.assertEqual(actual, code, f'byte mismatch vs Stage 4 evt17.py at {addr:#x}')
        self.assertEqual(r2.sha(self.image), e1.E1_SHA)

    def test_layout_rollback_and_solid_boot_tables(self):
        with self.assertRaises(ValueError):
            e1.build(e1.DEFAULT)
        with self.assertRaises(ValueError):
            e1.build(ROOT / 'invalid', acknowledge_experimental=True)

        self.assertEqual(len(self.image), r2.SIZE)
        self.assertEqual(self.image[r2.ID_POS:r2.ID_POS + 16], bytes.fromhex(r2.PAIR_ID))

        # Exact inverse back to L1 using only E1 spans
        restored_l1 = bytearray(self.image)
        for lo, hi, _ in self.e1_spans:
            restored_l1[lo - r2.BASE:hi - r2.BASE] = r2.at(self.l1_img, lo, hi - lo)
        self.assertEqual(bytes(restored_l1), self.l1_img)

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

        # Verify packaged output & sector-level rollback to L1, Route 2, and 90632c7
        out = e1.OUT_ROOT / ('verify-' + uuid4().hex)
        meta = e1.build(out, acknowledge_experimental=True)
        self.addCleanup(shutil.rmtree, out)
        self.assertFalse(meta['hardware_ready'])
        self.assertEqual(meta['overlay_sha256'], e1.E1_SHA)
        self.assertEqual(meta['changed_bytes_vs_l1'], 172)
        self.assertEqual(meta['rx_page_blank_tail_bytes'], 898)
        self.assertEqual([s['ospi'] for s in meta['sectors_vs_l1']], ['0x211000', '0xca9000'])

        raw = bytearray((out / 'cpapp-b.ospi-bswap16.bin').read_bytes())
        for item in meta['sectors_vs_l1']:
            sec = int(item['ospi'], 0)
            pos = sec - r2.OSPI
            self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['after'])
            raw[pos:pos + 4096] = (out / f'rollback-l1/nor_{sec:08x}.bin').read_bytes()
            self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['before'])
        self.assertEqual(r2.swap16(bytes(raw)), self.l1_img)

    def test_gm_zero_diff_and_third_party_bb1f7c_redirect(self):
        # GM 100 Macro: bit-for-bit zero difference at BB1FB8 across all rates/modes/CPSR
        for fps in (15, 30, 60, 120):
            for mode, z in ((1, 0), (4, 1)):
                for flags in (0x00000000, 0xA80A0000, 0xF80F0000):
                    vm_l1 = t.setup(self.l1_img, t.GM)
                    vm_e1 = t.setup(self.image, t.GM)
                    tgt_l1, s_l1 = run_end_gate(vm_l1, fps, mode=mode, z=z, flags=flags)
                    tgt_e1, s_e1 = run_end_gate(vm_e1, fps, mode=mode, z=z, flags=flags)
                    self.assertEqual(tgt_e1, e1.ORIG_FAST_END)
                    self.assertEqual((tgt_e1, s_e1), (tgt_l1, s_l1),
                                     f'GM diff at {fps} fps mode={mode} flags={flags:#x}')

        # Sigma 35 DG II (H+4A=0 or 1, BL[3E]=1) & Samyang 35/2.8 (H+4A=0, BL[3E]=0)
        for ident, h4a in ((t.SIG, 0), (t.SIG, 1), (t.SAM, 0)):
            for fps in (60, 120):
                vm_l1 = t.setup(self.l1_img, ident)
                vm_e1 = t.setup(self.image, ident)
                tgt_l1, s_l1 = run_end_gate(vm_l1, fps, mode=1, z=0, h4a=h4a)
                tgt_e1, s_e1 = run_end_gate(vm_e1, fps, mode=1, z=0, h4a=h4a)
                self.assertEqual(tgt_l1, e1.ORIG_FAST_END)
                self.assertEqual(tgt_e1, e1.SLOW_END)
                # r0 unchanged, r1 set to SLOW_END_CB, r2..r12/SP/LR/CPSR unchanged, PC=SLOW_END
                self.assertEqual(s_e1[0], s_l1[0])
                self.assertEqual(s_e1[1], e1.SLOW_END_CB)
                self.assertEqual(s_e1[2:15], s_l1[2:15])
                self.assertEqual(s_e1[16], s_l1[16])

        # Samyang 35/2.8 with H+4A=1 must REJECT (BL[3E]==0) and fall back to ORIG_FAST_END!
        for fps in (60, 120):
            vm_l1 = t.setup(self.l1_img, t.SAM)
            vm_e1 = t.setup(self.image, t.SAM)
            self.assertEqual(
                run_end_gate(vm_e1, fps, mode=1, z=0, h4a=1),
                run_end_gate(vm_l1, fps, mode=1, z=0, h4a=1),
            )

    def test_negative_guards_and_65536_lens_id_exhaust(self):
        negatives = [
            dict(flow=3),
            dict(c1=1),
            dict(mode=0),
            dict(mode=2),
            dict(mode=4),
            dict(mode=7),
            dict(z=1),
            dict(parent_ms=16),
            dict(sync_ms=33),
            dict(afc=1),
            dict(bl19=0),
            dict(h4a=1, bl3e=0),
        ]
        for kw in negatives:
            vm_l1 = t.setup(self.l1_img, t.SIG)
            vm_e1 = t.setup(self.image, t.SIG)
            res_l1 = run_end_gate(vm_l1, 120, **kw)
            res_e1 = run_end_gate(vm_e1, 120, **kw)
            self.assertEqual(res_e1, res_l1, f'negative guard failed for {kw}')

        # Exhaustive 65,536 lens ID sweep directly through E_GUARD (0x00119B80)
        vm = t.setup(self.image, t.SIG)
        t.rate(vm, 3, 120)
        t.gates(vm)
        t.sync_window(vm)
        vm.boundaries = {}
        ctx = t.P + 0x20
        vm.word(t.P + 0xBEC, 4)
        vm.word(t.P + 0x9F4, 8)
        vm.byte(FP + 0xC1, 0)
        vm.word(l1.MODE_ADDR, 1)
        vm.byte(e1.Z_FLAG_ADDR, 0)
        vm.byte(e1.H_4A_ADDR, 1)
        accepted = []
        for ident in range(0x10000):
            vm.u.mem_write(t.LIF + 0x2B, struct.pack('<H', ident))
            vm.byte(0x01BD1328, 1)
            ret = vm.run(e1.E_GUARD, ctx)
            if ret == 1:
                accepted.append(ident)
        self.assertEqual(accepted, list(l1.ALLOWED_IDS))

    def test_l1_selector_intact_on_e1_image(self):
        for ident in (t.GM, t.SIG, t.SAM):
            for fps in (15, 30, 60, 120):
                vm_l1 = t.setup(self.l1_img, ident)
                vm_e1 = t.setup(self.image, ident)
                self.assertEqual(
                    l1_tests.run_selector(vm_e1, fps),
                    l1_tests.run_selector(vm_l1, fps),
                    f'L1 selector diverged on E1 for {ident:#x} @ {fps} fps',
                )


if __name__ == '__main__':
    unittest.main()
