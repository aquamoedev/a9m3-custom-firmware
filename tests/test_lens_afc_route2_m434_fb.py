"""Offline acceptance tests for Route 2 + L1 + E1 + C5R + P1 + M4-1D + M4-34 + M4-34-FB.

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
    str(ROOT / 'build/af19-prio'),
]

import audit_boot_page_tables as boot
import build_lens_afc_route2 as r2
import build_lens_afc_route2_l1 as l1
import build_lens_afc_route2_p1 as p1
import build_lens_afc_route2_m41d as m41d
import build_lens_afc_route2_m434 as m434
import build_lens_afc_route2_m434_fb as m4fb
import lens_route2_replay as t
import test_lens_afc_route2_l1 as l1_tests
import test_lens_afc_route2_e1 as e1_tests
import test_lens_afc_route2_c5r as c5r_tests
import test_lens_afc_route2_m434 as m434_tests


AF_RING_BASE = 0x01A27E48
AF_RING_STRIDE = 0x13C
AF_RING_HEAD_ADDR = 0x01BCAF97
SEQ_BASE = 0x02290000
SEQ_DVCODE = SEQ_BASE + 0x14E0


def _run_range(vm, start_pc: int, stop_pcs: set[int], *, count: int = 50000) -> int:
    """Execute Thumb instructions from start_pc until hitting any PC in stop_pcs."""
    def _stop(cpu, pc, size, user_data):
        if pc in stop_pcs:
            cpu.emu_stop()

    hk = vm.u.hook_add(uc.UC_HOOK_CODE, _stop)
    try:
        vm.u.emu_start(start_pc | 1, 0x00FFFFFE, count=count)
    finally:
        vm.u.hook_del(hk)
    return vm.u.reg_read(a.UC_ARM_REG_PC) & ~1


def _init_af_ring(vm, slots: list[dict], head_idx: int = 2):
    """Populate 32-slot AF Ring at 0x01A27E48 and head pointer at 0x01BCAF97."""
    vm.u.mem_write(AF_RING_BASE, bytes(32 * AF_RING_STRIDE))
    vm.byte(AF_RING_HEAD_ADDR, head_idx)
    for idx, cfg in enumerate(slots):
        base = AF_RING_BASE + idx * AF_RING_STRIDE
        vm.word(base + 0x00, cfg.get('seq', idx + 1))
        vm.word(base + 0x04, cfg.get('fid', 300 + idx))
        vm.byte(base + 0x0D, cfg.get('done_flag', 0))
        vm.byte(base + 0x0F, cfg.get('pdaf_ready', 1))
        vm.byte(base + 0x10, cfg.get('dv_seen', 0))
        vm.byte(base + 0x11, cfg.get('fcpos_flag', 0))
        vm.byte(base + 0x12, cfg.get('is_fcpos_lens', 0))
        vm.byte(base + 0x13, cfg.get('dv_en', 1))
        vm.word(base + 0x18, cfg.get('state18', 2))
        vm.byte(base + 0x30, cfg.get('flag30', 0))
        vm.byte(base + 0x5A, cfg.get('f5a', 0))
        vm.byte(base + 0x5B, cfg.get('fcpos_valid', 0))
        vm.byte(base + 0x5C, cfg.get('dvcode_valid', 0))
        vm.byte(base + 0x5E, cfg.get('zoom_chg', 0))
        vm.word(base + 0xB8, cfg.get('b8', 1))
        vm.byte(base + 0x13A, cfg.get('f13a', 0))


def _setup_fb_vm(
    image: bytes,
    ident: int,
    *,
    prio: int = 2,
    cadence: int = 8,
    mode_m: int = 4,
    s0_10: int = 4,
    b1d_blk: int = 0,
    bl_1d: int | None = None,
    bl_4a: int | None = None,
    m4_flag: int = 1,
    now_us: int = 5000000,
):
    vm = t.setup(image, ident)
    # Match active AF-C burst state expected by L1_GUARD (0x001198D0)
    vm.byte(0x01BCB182, 0)
    vm.byte(0x01BCB183, 0)
    vm.byte(0x01BCB185, 0)
    vm.byte(0x01BD0D96, 0)
    vm.byte(0x01BCAF9D, 0)
    vm.byte(0x01BCB297, 0)
    vm.word(m41d.S0_ADDR + 0x10, s0_10)
    vm.byte(m41d.B1D_BLK_ADDR, b1d_blk)
    vm.word(m41d.MODE_ADDR, mode_m)
    vm.word(p1.SYNC_PTR_ADDR, p1.SYNC_MAIN_ADDR)
    vm.word(p1.SYNC_AFC_PRIO_ADDR, prio)
    vm.word(t.SYNC + 0x1E18, cadence)
    if bl_1d is not None:
        vm.byte(t.BL + 0x1D, bl_1d)
    if bl_4a is not None:
        vm.byte(t.BL + 0x4A, bl_4a)
    vm.byte(m4fb.M4_ACTIVE_FLAG_ADDR, m4_flag)
    # Lens mount flag [0x013B7760] = 1 so 0x00AA4170 / 0x00AA3BF6 take real mounted-lens path
    vm.word(0x013B7760, 1)
    return vm


class Route2M434FbTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = r2.BASE_FILE.read_bytes()
        (cls.image, cls.m434_img, cls.m41d_img, cls.p1_img, cls.c5r_img, cls.e1_img,
         cls.l1_img, cls.route2, cls.sections, cls.all_spans,
         cls.m434_fb_spans) = m4fb.assemble_m434_fb(cls.base)

    def test_layout_rollback_and_solid_boot_tables(self):
        with self.assertRaises(ValueError):
            m4fb.build(m4fb.DEFAULT)
        with self.assertRaises(ValueError):
            m4fb.build(ROOT / 'invalid', acknowledge_experimental=True)

        self.assertEqual(len(self.image), r2.SIZE)
        self.assertEqual(self.image[r2.ID_POS:r2.ID_POS + 16], bytes.fromhex(r2.PAIR_ID))
        self.assertEqual(r2.sha(self.image), m4fb.M434_FB_SHA)

        # Exact inverse back to M4-34 using only M4-34-FB spans
        restored_m434 = bytearray(self.image)
        for lo, hi, _ in self.m434_fb_spans:
            restored_m434[lo - r2.BASE:hi - r2.BASE] = r2.at(self.m434_img, lo, hi - lo)
        self.assertEqual(bytes(restored_m434), self.m434_img)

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

        # Packaged build & exact rollback verification
        out = m4fb.OUT_ROOT / ('verify-' + uuid4().hex)
        meta = m4fb.build(out, acknowledge_experimental=True)
        self.addCleanup(shutil.rmtree, out)
        self.assertFalse(meta['hardware_ready'])
        self.assertEqual(meta['camera_writes'], 0)
        self.assertEqual(meta['overlay_sha256'], m4fb.M434_FB_SHA)
        self.assertEqual(meta['m434_fb_added_rx_bytes'], 70)
        self.assertEqual(meta['changed_bytes_vs_m434'], 86)
        self.assertEqual(meta['rx_page_blank_tail_bytes'], 2)
        self.assertEqual([s['ospi'] for s in meta['sectors_vs_m434']],
                         ['0x211000', '0x505000', '0xbc7000'])

        for prefix, key, target_img in (
            ('rollback-m434', 'sectors_vs_m434', self.m434_img),
            ('rollback-m41d', 'sectors_vs_m41d', self.m41d_img),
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

    def test_gm_zero_diff_and_all_prior_stages_intact(self):
        # GM 100 Macro: bit-for-bit 0-diff on L1/P1/M4-1D/M4-34 AND all 3 new M4-34-FB hooks
        for fps in (15, 30, 60, 120):
            for prio in (0, 1, 2):
                for flags in (0x00000000, 0xA80A0000, 0xF80F0000):
                    vm_m434 = t.setup(self.m434_img, t.GM)
                    vm_cur = t.setup(self.image, t.GM)
                    vm_m434.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    vm_cur.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    self.assertEqual(
                        l1_tests.run_selector(vm_cur, fps, flags=flags),
                        l1_tests.run_selector(vm_m434, fps, flags=flags),
                    )
                    vm_cur.word(m41d.MODE_ADDR, 4)
                    vm_cur.word(t.SYNC + 0x1E18, 8)
                    self.assertEqual(vm_cur.run(m41d.M41D_A92512), vm_m434.run(m41d.ORIG_A92512_CALLEE))
                    self.assertEqual(vm_cur.run(m41d.M41D_AF65F4), vm_m434.run(m41d.ORIG_AF65F4_CALLEE))

        # Direct verification of all 3 M4-34-FB hooks on GM 0x807D (prio 0, 1, 2): exact native behavior!
        for prio in (0, 1, 2):
            vm = _setup_fb_vm(self.image, t.GM, prio=prio, mode_m=4, cadence=8, m4_flag=1)
            vm.boundaries[0x00A93A52] = lambda v: v.ret(0)
            vm.boundaries[0x00AA4580] = lambda v: v.ret(0)
            # Hook 1 (0x0040D118): native 0x00AA3D7A must execute -> sets [SEQ+0x152C]=1, [+0x1530]=deadline, [+0x1528]+=1
            vm.u.mem_write(SEQ_DVCODE, bytes(0x60))
            vm.word(SEQ_DVCODE + 0x48, 10)
            vm.byte(SEQ_DVCODE + 0x4C, 0)
            t.regs(vm, sp=t.STACK, r4=0x12345678, r5=SEQ_BASE)
            pc = _run_range(vm, 0x0040D112, {0x0040D11C})
            self.assertEqual(pc, 0x0040D11C)
            self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_SP), t.STACK)
            self.assertEqual(vm.read(SEQ_DVCODE + 0x4C, 1)[0], 1, f'GM prio={prio}: Hook 1 must run native 0x00AA3D7A')
            self.assertEqual(t.word(vm, SEQ_DVCODE + 0x50), 0x12345678)
            self.assertEqual(t.word(vm, SEQ_DVCODE + 0x48), 11)

            # Hook 2 (0x0040D130): native 0x00AD0688 must wipe pending AF Ring slot (+0x18 = 2 -> 3)
            _init_af_ring(vm, [dict(fid=400, state18=2, dv_seen=1)], head_idx=1)
            t.regs(vm, sp=t.STACK)
            pc = _run_range(vm, 0x0040D130, {0x0040D134})
            self.assertEqual(pc, 0x0040D134)
            self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_SP), t.STACK)
            self.assertEqual(t.word(vm, AF_RING_BASE + 0x18), 3, f'GM prio={prio}: Hook 2 must run native 0x00AD0688')
            self.assertEqual(vm.read(AF_RING_BASE + 0x10, 1)[0], 0)

            # Hook 3 (0x00ACF974): native *(u8*)0x01A136E0 read -> 1 clears [slot+0x13]=0, 0 keeps 1
            for flag_val, exp13 in ((1, 0), (0, 1)):
                vm.byte(m4fb.M4_ACTIVE_FLAG_ADDR, flag_val)
                vm.byte(AF_RING_BASE + 0x13, 0xEE)
                t.regs(vm, sp=t.STACK, r0=1, r4=AF_RING_BASE)
                pc = _run_range(vm, 0x00ACF974, {0x00ACF98A})
                self.assertEqual(pc, 0x00ACF98A)
                self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_SP), t.STACK)
                self.assertEqual(vm.read(AF_RING_BASE + 0x13, 1)[0], exp13)

        # Sigma & Samyang prior stages (L1/P1/E1/C5R) remain 100% identical to M4-34
        for ident in (t.SIG, t.SAM):
            for fps in (15, 30, 60, 120):
                for prio in (0, 1, 2):
                    vm_ref = t.setup(self.m434_img, ident)
                    vm_cur = t.setup(self.image, ident)
                    vm_ref.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    vm_cur.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    self.assertEqual(l1_tests.run_selector(vm_cur, fps), l1_tests.run_selector(vm_ref, fps))
        for ident in (t.GM, t.SIG, t.SAM):
            for fps in (15, 30, 60, 120):
                self.assertEqual(
                    e1_tests.run_end_gate(t.setup(self.image, ident), fps),
                    e1_tests.run_end_gate(t.setup(self.m434_img, ident), fps),
                )
        for ident in (t.GM, t.SIG):
            for fps in (60, 120):
                self.assertEqual(
                    c5r_tests.run_time_site(t.setup(self.image, ident), fps),
                    c5r_tests.run_time_site(t.setup(self.m434_img, ident), fps),
                )
                self.assertEqual(
                    c5r_tests.run_send_site(t.setup(self.image, ident), fps),
                    c5r_tests.run_send_site(t.setup(self.m434_img, ident), fps),
                )

    def test_m434_fb_negative_matrix_and_65536_lens_id_exhaust(self):
        # Every negative guard condition MUST fall through to 100% native behavior at all 3 hooks
        neg_cases = [
            ('af_prio_0_untouched', t.SIG, dict(prio=0)),
            ('mode_M1_untouched', t.SIG, dict(mode_m=1)),
            ('mode_M7_untouched', t.SIG, dict(mode_m=7)),
            ('rate_30fps_untouched', t.SIG, dict(cadence=33)),
            ('rate_15fps_untouched', t.SIG, dict(cadence=66)),
            ('s0_not_mounted', t.SIG, dict(s0_10=0)),
            ('b1d_blocked', t.SIG, dict(b1d_blk=1)),
            ('bl_1d_absent', t.SIG, dict(bl_1d=0)),
            ('bl_4a_present', t.SIG, dict(bl_4a=1)),
            ('gm_807d_untouched', t.GM, dict(prio=2)),
        ]
        for label, ident, kw in neg_cases:
            vm = _setup_fb_vm(self.image, ident, m4_flag=1, **kw)
            vm.boundaries[0x00A93A52] = lambda v: v.ret(0)
            vm.boundaries[0x00AA4580] = lambda v: v.ret(0)

            # Hook 1 must call native 0x00AA3D7A
            vm.u.mem_write(SEQ_DVCODE, bytes(0x60))
            vm.word(SEQ_DVCODE + 0x48, 5)
            t.regs(vm, sp=t.STACK, r4=0xCAFEBABE, r5=SEQ_BASE)
            self.assertEqual(_run_range(vm, 0x0040D112, {0x0040D11C}), 0x0040D11C, label)
            self.assertEqual(vm.read(SEQ_DVCODE + 0x4C, 1)[0], 1, f'{label}: Hook 1 did not fall through')
            self.assertEqual(t.word(vm, SEQ_DVCODE + 0x50), 0xCAFEBABE, label)

            # Hook 2 must call native 0x00AD0688
            _init_af_ring(vm, [dict(fid=500, state18=2, dv_seen=1)], head_idx=1)
            t.regs(vm, sp=t.STACK)
            self.assertEqual(_run_range(vm, 0x0040D130, {0x0040D134}), 0x0040D134, label)
            self.assertEqual(t.word(vm, AF_RING_BASE + 0x18), 3, f'{label}: Hook 2 did not fall through')

            # Hook 3 must read native *(u8*)0x01A136E0 == 1 -> [slot+0x13] = 0
            vm.byte(AF_RING_BASE + 0x13, 0xEE)
            t.regs(vm, sp=t.STACK, r0=1, r4=AF_RING_BASE)
            self.assertEqual(_run_range(vm, 0x00ACF974, {0x00ACF98A}), 0x00ACF98A, label)
            self.assertEqual(vm.read(AF_RING_BASE + 0x13, 1)[0], 0, f'{label}: Hook 3 did not fall through')

        # Exhaustive 65,536 lens ID sweep directly through M4FB_FLAG13 across prio 0, 1, 2
        for prio, expected in ((0, []), (1, list(l1.ALLOWED_IDS)), (2, list(l1.ALLOWED_IDS))):
            vm = _setup_fb_vm(self.image, t.SIG, prio=prio, mode_m=4, cadence=8, m4_flag=1)
            suppressed = []
            for ident in range(0x10000):
                vm.u.mem_write(t.LIF + 0x2B, struct.pack('<H', ident))
                vm.byte(0x01BD1328, 1)
                r0_out = vm.run(m4fb.M4FB_FLAG13, 1, 0xFF, count=500)
                r1_out = vm.u.reg_read(a.UC_ARM_REG_R1)
                self.assertEqual(r0_out, 1)
                if r1_out == 0:
                    suppressed.append(ident)
                else:
                    self.assertEqual(r1_out, 1)
            self.assertEqual(suppressed, expected, f'65536 ID sweep mismatch at M4FB_FLAG13 for prio={prio}')

    def test_m434_fb_full_closed_loop_dvcode_to_aa7a30_gate(self):
        """Side-by-side M4-34 (baseline) vs M4-34-FB (fixed) full feedback chain replay."""
        live_p51c = 302
        live_p04 = 24680
        live_sens = 174023
        live_zoom = 0x0010
        live_fnum = 0x0140
        now_us = 5000000

        def run_chain(img: bytes, ident: int, prio: int, cadence: int):
            vm = _setup_fb_vm(img, ident, prio=prio, cadence=cadence, mode_m=4, m4_flag=1, now_us=now_us)
            dispatched_slots = []
            log_msgs = []
            aa3976_calls = [0]

            # Boundary stubs ONLY for external HAL/log/disp helpers; ALL core AF feedback logic runs natively!
            vm.boundaries.update({
                0x00803750: lambda v: v.ret(now_us),
                0x00A93A52: lambda v: v.ret(0),
                0x00A3F052: lambda v: v.ret(0),
                0x006757B4: lambda v: (
                    v.u.mem_write(v.u.reg_read(a.UC_ARM_REG_R0), bytes(v.u.reg_read(a.UC_ARM_REG_R1))),
                    v.ret(v.u.reg_read(a.UC_ARM_REG_R0)),
                ),
                0x00ADDDEE: lambda v: v.ret(live_zoom),
                0x00ADE50E: lambda v: v.ret(live_p51c),
                0x00ADE51C: lambda v: (
                    v.u.mem_write(v.u.reg_read(a.UC_ARM_REG_R0), struct.pack('<H', 0)),
                    v.word(v.u.reg_read(a.UC_ARM_REG_R1), now_us),
                    v.ret(0),
                ),
                0x00ADE520: lambda v: v.ret(0),
                0x00ADE524: lambda v: v.ret(live_fnum),
                0x00ADE5DE: lambda v: (aa3976_calls.__setitem__(0, aa3976_calls[0] + 1), v.ret(live_p04)),
                0x00ADE5E2: lambda v: v.ret(live_sens),
                0x00B0C21E: lambda v: v.ret(0x02298000),
                0x00AA44C4: lambda v: v.ret(0x1234),
                0x00AA35DE: lambda v: v.ret(0),
                0x00AD2C58: lambda v: v.ret(0),
                0x00AA4580: lambda v: v.ret(0),
                0x00AA3818: lambda v: v.ret(0),
                0x00AD1CBA: lambda v: (
                    dispatched_slots.append((v.u.reg_read(a.UC_ARM_REG_R0), v.u.reg_read(a.UC_ARM_REG_R1))),
                    v.ret(1),
                ),
                0x00BDF3E2: lambda v: (
                    log_msgs.append(v.u.reg_read(a.UC_ARM_REG_R0)),
                    v.ret(0),
                ),
            })
            vm.u.mem_write(0x02298000, bytes(0x40))

            # Pre-seed SEQ+0x14E0 with leftover pre-burst blanking ([+0x4C]=1, deadline=now+16680)
            vm.u.mem_write(SEQ_DVCODE, bytes(0x60))
            vm.word(SEQ_DVCODE + 0x48, 1)
            vm.byte(SEQ_DVCODE + 0x4C, 1)
            vm.word(SEQ_DVCODE + 0x50, now_us + 16680)
            # Pre-seed two pending AF Ring slots (simulating 120 Hz frames arriving between 60 Hz cmd 0x35 replies)
            # First run Hook 3 (0x00ACF972..0x00ACF98A) to obtain each slot's real +0x13 value under M=4!
            slot_cfgs = []
            for idx in range(2):
                slot_va = AF_RING_BASE + idx * AF_RING_STRIDE
                vm.u.mem_write(slot_va, bytes(AF_RING_STRIDE))
                t.regs(vm, sp=t.STACK, r4=slot_va)
                self.assertEqual(_run_range(vm, 0x00ACF972, {0x00ACF98A}), 0x00ACF98A)
                f13 = vm.read(slot_va + 0x13, 1)[0]
                slot_cfgs.append(dict(fid=333 + idx, pdaf_ready=1, dv_en=f13, state18=2, b8=1))
            _init_af_ring(vm, slot_cfgs, head_idx=2)

            # 1. Execute 0x0040D112..0x0040D11C (Hook 1: M4FB_3D7A vs native 0x00AA3D7A)
            t.regs(vm, sp=t.STACK, r4=now_us + 16680, r5=SEQ_BASE)
            self.assertEqual(_run_range(vm, 0x0040D112, {0x0040D11C}), 0x0040D11C)
            blank_after_h1 = vm.read(SEQ_DVCODE + 0x4C, 1)[0]

            # 2. Execute 0x0040D130..0x0040D134 (Hook 2: M4FB_0688 vs native 0x00AD0688)
            t.regs(vm, sp=t.STACK)
            self.assertEqual(_run_range(vm, 0x0040D130, {0x0040D134}), 0x0040D134)
            st18_after_h2 = [t.word(vm, AF_RING_BASE + i * AF_RING_STRIDE + 0x18) for i in range(2)]

            # 3. Verify Kill #3 helpers (0x00AA3DF0, 0x00AA3E22, 0x00AD10EE)
            k3_df0 = vm.run(0x00AA3DF0, SEQ_DVCODE)
            k3_e22 = vm.run(0x00AA3E22, SEQ_DVCODE, now_us)
            k3_0ee = vm.run(0x00AD10EE, 333)

            # 4. Run real 0x00AA3BF6(SEQ_DVCODE, 0) (cmd 0x35 p51c -> 0x00AA3976 -> p04/sens & b_v)
            vm.run(0x00AA3BF6, SEQ_DVCODE, 0, count=50000)
            seq_idx = (t.word(vm, SEQ_DVCODE + 0x48) - 1) & 1
            rec_va = SEQ_DVCODE + seq_idx * 0x24
            rec_p04 = t.word(vm, rec_va + 0x08)
            rec_sens = t.word(vm, rec_va + 0x0C)
            rec_bv = vm.read(rec_va + 0x21, 1)[0]

            # 5. If b_v == 1 (just like real 0x00A8F1BE), deliver dvcode to AF Ring via real 0x00AD11EA(rec+4)
            if rec_bv == 1:
                vm.run(0x00AD11EA, rec_va + 4, count=100000)

            slots_out = []
            for i in range(2):
                s = AF_RING_BASE + i * AF_RING_STRIDE
                ready_rc = vm.run(0x00AD0576, s, count=20000)
                # 6. Execute real 0x00AA7AA4..0x00AA7AC4 fcpos||dvcode gate with r0 = slot + 0x20!
                t.regs(vm, sp=t.STACK, r0=s + 0x20)
                gate_pc = _run_range(vm, 0x00AA7AA4, {0x00AA7B36, 0x00AA7E52})
                slots_out.append(dict(
                    f13=vm.read(s + 0x13, 1)[0],
                    st18=t.word(vm, s + 0x18),
                    p04=t.word(vm, s + 0x38),
                    sens=t.word(vm, s + 0x3C),
                    f5a=vm.read(s + 0x5A, 1)[0],
                    f5b=vm.read(s + 0x5B, 1)[0],
                    f5c=vm.read(s + 0x5C, 1)[0],
                    ready_rc=ready_rc,
                    gate_pc=gate_pc,
                ))

            return dict(
                blank_after_h1=blank_after_h1,
                st18_after_h2=st18_after_h2,
                k3=(k3_df0, k3_e22, k3_0ee),
                aa3976_calls=aa3976_calls[0],
                rec=(rec_p04, rec_sens, rec_bv),
                dispatched=dispatched_slots,
                slots=slots_out,
                log_msgs=log_msgs,
            )

        for ident in (t.SIG, t.SAM):
            for prio in (2, 1):
                for cadence in (8, 16):
                    # Baseline M4-34 reproduces the EXACT live capture failure!
                    bad = run_chain(self.m434_img, ident, prio, cadence)
                    self.assertEqual(bad['blank_after_h1'], 1)
                    self.assertEqual(bad['st18_after_h2'], [3, 3])
                    self.assertEqual(bad['k3'][:2], (1, 1))
                    self.assertEqual(bad['aa3976_calls'], 0)
                    self.assertEqual(bad['rec'][2], 0)
                    self.assertEqual(bad['dispatched'], [])
                    for sl in bad['slots']:
                        self.assertEqual(sl['f13'], 0)
                        self.assertEqual(sl['st18'], 3)
                        self.assertEqual(sl['f5c'], 0)
                        self.assertEqual(sl['gate_pc'], 0x00AA7E52)  # Aborted: "LC: fcpos and dvcode are both disabled"
                    self.assertEqual(bad['log_msgs'], [0x0122A32F, 0x0122A32F])

                    # Fixed M4-34-FB unblanks the entire closed loop cleanly!
                    good = run_chain(self.image, ident, prio, cadence)
                    self.assertEqual(good['blank_after_h1'], 0)
                    self.assertEqual(good['st18_after_h2'], [2, 2])
                    self.assertEqual(good['k3'], (0, 0, 0))
                    self.assertEqual(good['aa3976_calls'], 1)
                    self.assertEqual(good['rec'], (live_p04, live_sens, 1))
                    self.assertEqual(
                        good['dispatched'],
                        [(AF_RING_BASE, 6), (AF_RING_BASE + AF_RING_STRIDE, 6)],
                    )
                    self.assertEqual(good['log_msgs'], [])
                    for sl in good['slots']:
                        self.assertEqual(sl['f13'], 1)
                        self.assertEqual(sl['st18'], 4)
                        self.assertEqual(sl['p04'], live_p04)
                        self.assertEqual(sl['sens'], live_sens)
                        self.assertEqual(sl['f5a'], 1)
                        self.assertEqual(sl['f5b'], 0)
                        self.assertEqual(sl['f5c'], 1)
                        self.assertEqual(sl['ready_rc'], 0)
                        self.assertEqual(sl['gate_pc'], 0x00AA7B36)  # PASSED 0x00AA7A30 PDAF gate!

    def test_m434_transport_loop_preserved_on_m434_fb(self):
        """Verify M4-34 10-VD even cmd 0x34 + odd cmd 0x35 transport loop remains 100% intact."""
        seq = [(3, 6800), (3, 6840), (3, 6880), (3, 6920), (0, 6920), (0, 6920)]
        for ident in (t.SIG, t.SAM):
            for prio in (2, 0):
                now_us = 5000000
                vm, st = m434_tests._setup_m434_transport_vm(
                    self.image, ident, prio=prio, s0_16=0, odd_vd=0, now_us=now_us, stub_af12ca=False
                )
                aa_out = 0x02158000
                cur_cmd = [3, 6800]

                def mock_aa9(v):
                    v.u.mem_write(aa_out, bytes(0x40))
                    v.word(aa_out + 0x00, cur_cmd[0])
                    v.word(aa_out + 0x08, cur_cmd[1])
                    v.ret(aa_out)

                vm.boundaries[0x00AA9FA6] = mock_aa9
                vm.boundaries[0x00B21ED0] = lambda v: v.ret(0)
                sl = 0x01A136E0
                p35 = 0x02281000
                vm.u.mem_write(p35, bytes([0x35, 0x00]))
                sent_34, sent_35 = [], 0

                for vd, (tp, pos) in enumerate(seq):
                    t_us = now_us + vd * 8333
                    odd = vd & 1
                    vm.byte(m434.ODD_VD_FLAG_ADDR, odd)
                    vm.word(0x01AAF610 + 0x14 + 0x04, t_us)
                    cur_cmd[0], cur_cmd[1] = tp, pos
                    vm.u.mem_write(sl, bytes(0x40))
                    vm.byte(sl, 1)
                    vm.word(sl + 8, t_us + 4166)
                    vm.word(sl + 0x10, 0x00A5D995)
                    vm.byte(sl + 0x29, 1)

                    st['clock'] = t_us + 100
                    vm.run(0x00A924C6, sl, count=100000)
                    tx_before = len(st['tx'])
                    st['clock'] = t_us + 200
                    vm.run(0x00AF65D6, 1, 1, count=100000)
                    m434_tests._drain_uart_events(vm, st)
                    st['clock'] = t_us + 4200
                    vm.run(0x00AF65D6, 1, 0, count=100000)
                    m434_tests._drain_uart_events(vm, st)
                    if len(st['tx']) > tx_before:
                        frm = st['tx'][-1]
                        self.assertEqual(frm[5], 0x34)
                        sent_34.append(struct.unpack_from('<H', frm, 6)[0])
                        m434_tests._sim_type2_rx(vm, bytes([0x34, 0x00, frm[6], frm[7]]) + bytes(20))
                    if odd == 1:
                        self.assertEqual(t.word(vm, m434.S0_ADDR + 0x24), 0)
                        self.assertEqual(vm.run(m434.TYPE2_ENQUEUE_FN, p35, 0x00B21ED1), 0)
                        m434_tests._drain_uart_events(vm, st)
                        self.assertEqual(st['tx'][-1][5:7], bytes([0x35, 0x00]))
                        sent_35 += 1
                        m434_tests._sim_type2_rx(vm, bytes([0x35]) + bytes(39))

                self.assertEqual(st['forbidden'], [])
                self.assertEqual(st['errors'], [])
                self.assertEqual(sent_35, 3)
                self.assertEqual(sent_34, [6800, 6880] if prio == 2 else [])


if __name__ == '__main__':
    unittest.main()
