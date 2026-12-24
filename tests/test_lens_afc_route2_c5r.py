"""Offline acceptance tests for Route 2 + L1 + E1 + C5R (short-budget speedup).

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
    str(ROOT / 'build/af18-speed'),
]

import audit_boot_page_tables as boot
import build_lens_afc_route2 as r2
import build_lens_afc_route2_l1 as l1
import build_lens_afc_route2_e1 as e1
import build_lens_afc_route2_c5r as c5r
import lens_route2_replay as t
import test_lens_afc_route2_l1 as l1_tests
import test_lens_afc_route2_e1 as e1_tests

FP = 0x01B03048
NOM = {15: 66, 30: 33, 60: 16, 120: 8}
MS = {15: 1, 30: 2, 60: 3, 120: 3}
ALL_REGS = [a.UC_ARM_REG_R0 + k for k in range(13)] + [
    a.UC_ARM_REG_SP, a.UC_ARM_REG_LR, a.UC_ARM_REG_PC, a.UC_ARM_REG_CPSR,
]
GRID = 16742


def snap(vm):
    return tuple(vm.u.reg_read(k) for k in ALL_REGS)


def setup_clean_h(vm, fps, *, state=c5r.STATE_FOCUS, h08=2, h10=5, h63=0,
                  mode=1, z=0, c1=0, h4a=0, h4f=1, h50=1,
                  base_ts=0x10000000, grid_ts=None, step=-6, q_idx=0):
    t.rate(vm, MS[fps], fps)
    t.gates(vm)
    sy = t.sync_window(vm)
    assert sy[0] == NOM[fps]
    vm.boundaries = {
        0x00648F38: lambda v: v.ret(0),  # uITRON sns_ctx() -> task context
        0x00644D0C: lambda v: v.ret(0),  # uITRON lock acquire -> E_OK
        0x00645164: lambda v: v.ret(0),  # uITRON lock release -> E_OK
    }

    if grid_ts is None:
        grid_ts = base_ts + GRID

    # Zero H, S0, Q, Qpub, Exclusion blocks cleanly before populating
    vm.u.mem_write(c5r.H_ADDR, bytes(0x100))
    vm.word(c5r.H_ADDR + 0x00, state)
    vm.word(c5r.H_ADDR + 0x08, h08)
    vm.word(c5r.H_ADDR + 0x0C, 1 if h08 == 2 else 0)
    vm.word(c5r.H_ADDR + 0x10, h10)
    vm.u.mem_write(c5r.H_ADDR + 0x14, struct.pack('<H', 0x0101))
    vm.word(c5r.H_ADDR + 0x18, grid_ts)          # slot 0
    vm.word(c5r.H_ADDR + 0x1C, grid_ts)          # slot 1
    vm.word(c5r.H_ADDR + 0x20, 1)                # latest = 1 - (1 & 1) = 0 -> slot 0
    vm.word(c5r.H_ADDR + 0x24, grid_ts)
    vm.word(c5r.H_ADDR + 0x3C, grid_ts)
    vm.word(c5r.H_ADDR + 0x40, grid_ts)
    vm.byte(c5r.H_ADDR + 0x4A, h4a)
    vm.byte(c5r.H_ADDR + 0x4F, h4f)
    vm.byte(c5r.H_ADDR + 0x50, h50)
    vm.word(c5r.H_ADDR + 0x58, 2143)
    vm.byte(c5r.H_ADDR + 0x63, h63)
    vm.word(c5r.H_ADDR + 0x9C, mode)
    vm.word(c5r.H_ADDR + 0xF0, 1)

    vm.byte(c5r.S0_ADDR + 0x16, 0)
    vm.byte(c5r.S0_ADDR + 0x21, 0)
    vm.word(c5r.S0_ADDR + 0x24, 0)
    vm.word(c5r.S0_ADDR + 0x34, 0)
    vm.byte(e1.Z_FLAG_ADDR, z)
    vm.byte(FP + 0xC1, c1)

    # Populate latest Q slot (latest = 1 - (q_idx & 1))
    vm.u.mem_write(c5r.Q_ADDR, bytes(0x60))
    vm.byte(c5r.Q_ADDR, q_idx)
    latest = 1 - (q_idx & 1)
    q_slot = c5r.Q_ADDR + 40 * latest
    vm.byte(q_slot + 0x04, 1)                                          # valid
    vm.u.mem_write(q_slot + 0x10, struct.pack('<i', step))             # signed relative step
    vm.u.mem_write(q_slot + 0x14, struct.pack('<H', 0x0102))           # type=2, flag=1
    vm.byte(q_slot + 0x16, 0)                                          # not hold
    vm.word(q_slot + 0x24, 0)
    vm.word(q_slot + 0x28, c5r.Q_CALLBACK)

    vm.word(c5r.QPUB_ADDR, base_ts)
    vm.u.mem_write(c5r.EXCLUSION_ADDR, bytes(0x20))
    vm.byte(c5r.EXCLUSION_ADDR, 1)
    vm.word(c5r.EXCLUSION_ADDR + 12, 2143)
    return q_slot


def run_time_site(vm, fps, *, now=0x10000000, grid_ts=None, step=-6,
                  mode=1, z=0, flags=0xA80A0000):
    if grid_ts is None:
        grid_ts = now + GRID
    setup_clean_h(vm, fps, state=c5r.STATE_FOCUS, h08=2, h10=5,
                  mode=mode, z=z, base_ts=now, grid_ts=grid_ts, step=step)

    # Build a synthetic B1987A stack frame matching Focus-consumer caller (0x00B197CD).
    # Inside C5R_TIME after save_regs (64 B = 0x40 B):
    #   [sp + 0x58] -> [entry_sp + 0x18] == 0
    #   [sp + 0x7C] -> [entry_sp + 0x3C] == 0x00B197CD (B197C8 caller)
    sp = t.STACK
    vm.u.mem_write(sp, bytes(0x100))
    vm.word(sp + 0x18, 0)
    vm.word(sp + 0x3C, 0x00B197CD)

    r7_ptr = c5r.QPUB_ADDR
    for i in range(13):
        vm.u.reg_write(a.UC_ARM_REG_R0 + i, 0x55AA1000 + i)
    t.regs(vm, r4=c5r.H_ADDR, r5=sp + 0x80, r6=0x11223344, r7=r7_ptr, r8=now, sp=sp, lr=0x100001)
    vm.u.reg_write(a.UC_ARM_REG_CPSR, (vm.u.reg_read(a.UC_ARM_REG_CPSR) & ~0xF80F0000) | flags)
    vm.trace.clear()
    vm.writes.clear()

    hit = []

    def stop_on_target(cpu, address, size, _):
        if address in (c5r.ORIG_TIME_CALLEE, c5r.ORIG_TIME_TAIL):
            hit.append(address)
            cpu.emu_stop()

    hk = vm.u.hook_add(uc.UC_HOOK_CODE, stop_on_target)
    try:
        vm.u.emu_start(c5r.SITE_TIME | 1, 0, count=2000)
    finally:
        vm.u.hook_del(hk)
    assert len(hit) == 1, f'did not reach time target: pc={vm.u.reg_read(a.UC_ARM_REG_PC):#x}'
    return hit[0], snap(vm), list(vm.writes)


def run_send_site(vm, fps, *, d_ticks=GRID, base_ts=0x10000000, grid_ts=None,
                  step=-6, mode=1, z=0, flags=0xA80A0000):
    if grid_ts is None:
        grid_ts = base_ts + GRID
    q_slot = setup_clean_h(vm, fps, state=c5r.STATE_FOCUS, h08=2, h10=5,
                           mode=mode, z=z, base_ts=base_ts, grid_ts=grid_ts, step=step)

    sp = t.STACK
    vm.u.mem_write(sp, bytes(0x40))
    for i in range(13):
        vm.u.reg_write(a.UC_ARM_REG_R0 + i, 0x77CC3000 + i)
    t.regs(vm, r5=d_ticks, r11=q_slot, sp=sp, lr=0x100001)
    vm.u.reg_write(a.UC_ARM_REG_CPSR, (vm.u.reg_read(a.UC_ARM_REG_CPSR) & ~0xF80F0000) | flags)
    vm.trace.clear()
    vm.writes.clear()

    ret_pc = c5r.SITE_SEND + 4
    hit = []

    def stop_on_target(cpu, address, size, _):
        if address in (c5r.ORIG_SEND_CALLEE, ret_pc):
            hit.append(address)
            cpu.emu_stop()

    hk = vm.u.hook_add(uc.UC_HOOK_CODE, stop_on_target)
    try:
        vm.u.emu_start(c5r.SITE_SEND | 1, 0, count=2000)
    finally:
        vm.u.hook_del(hk)
    assert len(hit) == 1, f'did not reach send target: pc={vm.u.reg_read(a.UC_ARM_REG_PC):#x}'
    return hit[0], snap(vm), list(vm.writes)


class Route2C5RTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = r2.BASE_FILE.read_bytes()
        (cls.image, cls.e1_img, cls.l1_img, cls.route2,
         cls.sections, cls.all_spans, cls.c5r_spans) = c5r.assemble_c5r(cls.base)

    def test_exact_match_with_stage5_speed_and_layout(self):
        import speed
        expected_blocks = speed.blocks18('C5R')
        expected_vas = {
            c5r.C5R_GUARD, c5r.C5R_QGUARD, c5r.C5R_TIME,
            c5r.C5R_SEND, c5r.C5R_TIER, c5r.SITE_TIME, c5r.SITE_SEND,
        }
        self.assertEqual(set(expected_blocks), expected_vas)
        for addr, code in expected_blocks.items():
            actual = r2.at(self.image, addr, len(code))
            self.assertEqual(actual, code, f'byte mismatch vs Stage 5 speed.py at {addr:#x}')

        layout = json.loads((ROOT / 'build/af18-speed/layout.json').read_text(encoding='utf-8'))['C5R']
        self.assertEqual(layout['sha256'], c5r.C5R_SHA)
        self.assertEqual(r2.sha(self.image), c5r.C5R_SHA)
        for addr_s, info in layout['blocks'].items():
            addr = int(addr_s, 16)
            expected = bytes.fromhex(info['bytes'])
            self.assertEqual(len(expected), info['length'])
            self.assertEqual(r2.at(self.image, addr, len(expected)), expected,
                             f'byte mismatch vs layout.json at {addr_s}')

    def test_layout_rollback_and_solid_boot_tables(self):
        with self.assertRaises(ValueError):
            c5r.build(c5r.DEFAULT)
        with self.assertRaises(ValueError):
            c5r.build(ROOT / 'invalid', acknowledge_experimental=True)

        self.assertEqual(len(self.image), r2.SIZE)
        self.assertEqual(self.image[r2.ID_POS:r2.ID_POS + 16], bytes.fromhex(r2.PAIR_ID))

        # Exact inverse back to E1 using only C5R spans
        restored_e1 = bytearray(self.image)
        for lo, hi, _ in self.c5r_spans:
            restored_e1[lo - r2.BASE:hi - r2.BASE] = r2.at(self.e1_img, lo, hi - lo)
        self.assertEqual(bytes(restored_e1), self.e1_img)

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

        # Packaged build & sector-level rollback to E1 and L1
        out = c5r.OUT_ROOT / ('verify-' + uuid4().hex)
        meta = c5r.build(out, acknowledge_experimental=True)
        self.addCleanup(shutil.rmtree, out)
        self.assertFalse(meta['hardware_ready'])
        self.assertEqual(meta['overlay_sha256'], c5r.C5R_SHA)
        self.assertEqual(meta['c5r_added_rx_bytes'], 1042)
        self.assertEqual(meta['changed_bytes_vs_e1'], 1008)
        self.assertEqual(meta['rx_page_blank_tail_bytes'], 462)
        self.assertEqual([s['ospi'] for s in meta['sectors_vs_e1']],
                         ['0x211000', '0xbef000', '0xc11000'])

        raw = bytearray((out / 'cpapp-b.ospi-bswap16.bin').read_bytes())
        for item in meta['sectors_vs_e1']:
            sec = int(item['ospi'], 0)
            pos = sec - r2.OSPI
            self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['after'])
            raw[pos:pos + 4096] = (out / f'rollback-e1/nor_{sec:08x}.bin').read_bytes()
            self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['before'])
        self.assertEqual(r2.swap16(bytes(raw)), self.e1_img)

    def test_tier_selector_and_65536_lens_id_exhaust(self):
        # Verify tier policy across Sigma 0xC583 and Samyang 0xC932
        for ident, nom, cases in (
            (t.SIG, 8,  [(0, 0), (1, 6), (-1, 6), (-6, 6), (40, 6), (-127, 6), (127, 6),
                         (128, 0), (-128, 0), (-142, 0), (255, 0), (-256, 0), (-0x80000000, 0)]),
            (t.SIG, 16, [(0, 0), (1, 14), (-6, 14), (127, 14), (-127, 14), (128, 0), (-128, 0)]),
            (t.SAM, 8,  [(0, 0), (1, 14), (-6, 14), (127, 14), (-127, 14), (128, 0), (-128, 0)]),
            (t.SAM, 16, [(0, 0), (1, 14), (-6, 14), (127, 14), (-127, 14), (128, 0), (-128, 0)]),
        ):
            vm = t.setup(self.image, ident)
            vm.boundaries = {
        0x00648F38: lambda v: v.ret(0),  # uITRON sns_ctx() -> task context
        0x00644D0C: lambda v: v.ret(0),  # uITRON lock acquire -> E_OK
        0x00645164: lambda v: v.ret(0),  # uITRON lock release -> E_OK
    }
            for step, expected in cases:
                ret = vm.run(c5r.C5R_TIER, step & 0xFFFFFFFF, nom)
                self.assertEqual(ret, expected,
                                 f'tier mismatch ident={ident:#x} nom={nom} step={step}')

        # Negative guards on C5R_GUARD (0x00119650)
        vm = t.setup(self.image, t.SIG)
        setup_clean_h(vm, 120)
        self.assertEqual(vm.run(c5r.C5R_GUARD), 1)
        for desc, mutate in (
            ('FocusWait state', lambda v: v.word(c5r.H_ADDR, 0x013B759C)),
            ('State 9',         lambda v: v.word(c5r.H_ADDR, 0x013B75A8)),
            ('M=4',             lambda v: v.word(c5r.H_ADDR + 0x9C, 4)),
            ('Z=1',             lambda v: v.byte(e1.Z_FLAG_ADDR, 1)),
            ('FP+C1=1',         lambda v: v.byte(FP + 0xC1, 1)),
            ('H+4D=1',          lambda v: v.byte(c5r.H_ADDR + 0x4D, 1)),
            ('S0+24=2',         lambda v: v.word(c5r.S0_ADDR + 0x24, 2)),
            ('BL[19]=0',        lambda v: v.byte(l1.BL_ADDR + 0x19, 0)),
            ('H+4A=1 & BL[3E]=0', lambda v: (v.byte(c5r.H_ADDR + 0x4A, 1), v.byte(l1.BL_ADDR + 0x3E, 0))),
        ):
            vm_n = t.setup(self.image, t.SIG)
            setup_clean_h(vm_n, 120)
            mutate(vm_n)
            self.assertEqual(vm_n.run(c5r.C5R_GUARD), 0, f'C5R_GUARD should reject {desc}')

        # Exhaustive 65,536 lens ID sweep directly through C5R_GUARD
        vm_id = t.setup(self.image, t.SIG)
        setup_clean_h(vm_id, 120)
        accepted = []
        for ident in range(0x10000):
            vm_id.u.mem_write(t.LIF + 0x2B, struct.pack('<H', ident))
            vm_id.byte(0x01BD1328, 1)
            if vm_id.run(c5r.C5R_GUARD) == 1:
                accepted.append(ident)
        self.assertEqual(accepted, list(l1.ALLOWED_IDS))

    def test_gm_zero_diff_at_both_c5r_sites(self):
        for fps in (15, 30, 60, 120):
            for mode, z in ((1, 0), (4, 1)):
                for flags in (0x00000000, 0xA80A0000, 0xF80F0000):
                    # Site 1: 0x00B198A6 (B1987A time hook)
                    vm_e1 = t.setup(self.e1_img, t.GM)
                    vm_c5 = t.setup(self.image, t.GM)
                    res_e1 = run_time_site(vm_e1, fps, mode=mode, z=z, flags=flags)
                    res_c5 = run_time_site(vm_c5, fps, mode=mode, z=z, flags=flags)
                    self.assertEqual(res_c5[0], c5r.ORIG_TIME_CALLEE)
                    self.assertEqual(res_c5, res_e1,
                                     f'GM diff at B198A6 {fps} fps mode={mode} flags={flags:#x}')

                    # Site 2: 0x00AF714E (AF70E4 dispatch hook)
                    vm_e1s = t.setup(self.e1_img, t.GM)
                    vm_c5s = t.setup(self.image, t.GM)
                    s_e1 = run_send_site(vm_e1s, fps, mode=mode, z=z, flags=flags)
                    s_c5 = run_send_site(vm_c5s, fps, mode=mode, z=z, flags=flags)
                    self.assertEqual(s_c5[0], c5r.ORIG_SEND_CALLEE)
                    self.assertEqual(s_c5, s_e1,
                                     f'GM diff at AF714E {fps} fps mode={mode} flags={flags:#x}')

    def test_c5r_time_clamp_and_dispatch_recheck(self):
        now = 0x10000000
        # 1) Sigma 120 fps small step (-6) -> 1 grid (now + 16742), jumps to B19A76
        vm_120 = t.setup(self.image, t.SIG)
        tgt, regs, _ = run_time_site(vm_120, 120, now=now, grid_ts=now + GRID, step=-6)
        self.assertEqual(tgt, c5r.ORIG_TIME_TAIL)
        self.assertEqual(regs[6], now + GRID)       # r6 = chosen target deadline
        self.assertEqual(t.word(vm_120, c5r.H_ADDR + 0x24), now + GRID)

        # 2) Sigma 60 fps small step (-6) -> 14 ms needs 2 grids (now + 33484)
        vm_60 = t.setup(self.image, t.SIG)
        tgt60, regs60, _ = run_time_site(vm_60, 60, now=now, grid_ts=now + GRID, step=-6)
        self.assertEqual(tgt60, c5r.ORIG_TIME_TAIL)
        self.assertEqual(regs60[6], now + 2 * GRID)
        self.assertEqual(t.word(vm_60, c5r.H_ADDR + 0x24), now + 2 * GRID)

        # 3) Large step (-128) -> falls back identically to native B2F8B4
        vm_e1_lg = t.setup(self.e1_img, t.SIG)
        vm_c5_lg = t.setup(self.image, t.SIG)
        self.assertEqual(
            run_time_site(vm_c5_lg, 120, now=now, grid_ts=now + GRID, step=-128),
            run_time_site(vm_e1_lg, 120, now=now, grid_ts=now + GRID, step=-128),
        )

        # 4) AF714E normal 1-grid dispatch (D=16742, 6 ms budget -> L=4742, returns via bx lr)
        vm_ok = t.setup(self.image, t.SIG)
        tgt_ok, regs_ok, _ = run_send_site(vm_ok, 120, d_ticks=GRID, base_ts=now, grid_ts=now + GRID, step=-6)
        self.assertEqual(tgt_ok, c5r.SITE_SEND + 4)
        self.assertEqual(regs_ok[0], GRID - 6 * 2000)   # r0 = L = 4742
        self.assertEqual(regs_ok[5], GRID)              # r5 = D unchanged

        # 5) AF714E C5R late-arrival recheck (D=12742, 2 ms late -> rolls +1 grid via B18A12!)
        vm_late = t.setup(self.image, t.SIG)
        tgt_l, regs_l, _ = run_send_site(vm_late, 120, d_ticks=GRID - 4000, base_ts=now, grid_ts=now + GRID, step=-6)
        self.assertEqual(tgt_l, c5r.SITE_SEND + 4)
        self.assertEqual(regs_l[5], 2 * GRID - 4000)                 # D updated to 29484 (+1 grid)
        self.assertEqual(regs_l[0], (2 * GRID - 4000) - 6 * 2000)    # L = 17484 -> still 6 ms budget
        self.assertEqual(t.word(vm_late, c5r.H_ADDR + 0x20), 2)      # B18A12 toggled active slot 0 -> 1
        self.assertEqual(t.word(vm_late, c5r.H_ADDR + 0x1C), now + 2 * GRID)
        self.assertEqual(t.word(vm_late, c5r.H_ADDR + 0x24), now + 2 * GRID)
        self.assertEqual(t.word(vm_late, c5r.H_ADDR + 0x3C), now + 2 * GRID)
        self.assertEqual(t.word(vm_late, c5r.H_ADDR + 0x40), now + 2 * GRID)

    def test_l1_and_e1_intact_on_c5r_image(self):
        for ident in (t.GM, t.SIG, t.SAM):
            for fps in (15, 30, 60, 120):
                vm_e1 = t.setup(self.e1_img, ident)
                vm_c5 = t.setup(self.image, ident)
                self.assertEqual(
                    l1_tests.run_selector(vm_c5, fps),
                    l1_tests.run_selector(vm_e1, fps),
                    f'L1 selector diverged on C5R for {ident:#x} @ {fps} fps',
                )
                vm_e1e = t.setup(self.e1_img, ident)
                vm_c5e = t.setup(self.image, ident)
                self.assertEqual(
                    e1_tests.run_end_gate(vm_c5e, fps),
                    e1_tests.run_end_gate(vm_e1e, fps),
                    f'E1 end-gate diverged on C5R for {ident:#x} @ {fps} fps',
                )


if __name__ == '__main__':
    unittest.main()
