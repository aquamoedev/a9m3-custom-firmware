"""Offline acceptance tests for Route 2 + L1 + E1 + C5R + P1 + M4-1D + M4-34 + M4-34-FB + M4-34-FB2 + C30.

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
import build_lens_afc_route2_e1 as e1
import build_lens_afc_route2_c5r as c5r
import build_lens_afc_route2_m434_fb2 as m4fb2
import build_lens_afc_route2_c30 as c30
import lens_route2_replay as t
import test_lens_afc_route2_l1 as l1_tests
import test_lens_afc_route2_c5r as c5r_tests
import test_lens_afc_route2_m434 as m434_tests
import test_lens_afc_route2_m434_fb2 as fb2_tests

SYNC_MAIN = t.SYNC
SYNC_CLONE = 0x02180000  # Clean scratch RAM for alternate Sync clone pointer


def _half(vm, addr: int, val: int) -> None:
    vm.u.mem_write(addr, struct.pack('<H', val & 0xFFFF))


def _setup_c30_vm(
    image: bytes,
    *,
    lens_id: int = t.SIG,
    sync_ptr: int = SYNC_MAIN,
    sync_ms: int = 33,
    af_mode: int = 3,
    afc_prio: int = 2,
    m_mode: int = 1,
    grid_q8: int = 2143,
    phase_q8: int = 3584,
    h30: int = 25,
    h34: int = 25,
    h4a: int = 0,
    h4d: int = 1,
    h63: int = 0,
    h1c_slot: int = 2871267262,
    vd_sb: int = 2871207329,
    vd_fp: int = 33366,
    now_ticks: int = 2871212000,
    bl_3e: int | None = None,
    gm_caps: bool = False,
):
    """Build a Unicorn VM from REAL captured lens RAM for 0x00B1987A / 0x00AF70E4 / 0x00B18C32 replay."""
    vm = t.setup(image, lens_id)
    if bl_3e is not None:
        vm.byte(l1.BL_ADDR + 0x3E, bl_3e)
    if lens_id != t.GM:
        vm.byte(l1.BL_ADDR + 0x19, 1)
        vm.byte(l1.BL_ADDR + 0x34, 1)

    # Sync holder & target Sync struct (supports both SYNC_MAIN and SYNC_CLONE)
    if sync_ptr == SYNC_CLONE:
        vm.u.mem_write(SYNC_CLONE, vm.read(SYNC_MAIN, 0x6100))
    vm.word(c30.SYNC_HOLDER_ADDR, sync_ptr)
    if sync_ptr:
        vm.word(sync_ptr + 0x7D4, af_mode)
        vm.word(sync_ptr + 0x848, afc_prio)
        vm.word(sync_ptr + 0x1E18, sync_ms)

    # Zero Z, C1, and ensure S0 UART open (S0+0x15 = 1)
    vm.byte(e1.Z_FLAG_ADDR, 0)
    vm.byte(e1.FP_C1_ADDR, 0)
    vm.byte(c5r.S0_ADDR + 0x15, 1)
    vm.byte(c5r.S0_ADDR + 0x16, 0)
    vm.byte(c5r.S0_ADDR + 0x21, 0)
    vm.word(c5r.S0_ADDR + 0x24, 0)
    vm.word(c5r.S0_ADDR + 0x34, 0)

    # CamCurve+2772 = 0 (real silicon verified: L = 16600 ticks = 8.300 ms)
    vm.byte(0x01396292, 0)

    # Populate H (0x01AA50E8) matching real silicon hi30_c932_bal_1798114112.txt
    h = c5r.H_ADDR
    vm.u.mem_write(h, bytes(0x100))
    vm.word(h + 0x00, c5r.STATE_FOCUS)
    vm.word(h + 0x08, 0)
    vm.word(h + 0x0C, 0)
    vm.word(h + 0x10, 0)
    _half(vm, h + 0x14, 0x0101)
    # H+0x20 = 2 -> bic(1, 2) = 1 -> active slot index 1 -> H+0x1C holds initial Qpub[0]
    vm.word(h + 0x18, 0)
    vm.word(h + 0x1C, h1c_slot)
    vm.word(h + 0x20, 2)
    phase_ticks = (phase_q8 * 2000) >> 8
    vm.word(h + 0x24, (h1c_slot - phase_ticks) & 0xFFFFFFFF)
    vm.word(h + 0x30, h30)
    vm.word(h + 0x34, h34)
    vm.byte(h + 0x4A, h4a)
    vm.byte(h + 0x4D, h4d)
    vm.byte(h + 0x50, 1)
    vm.word(h + 0x54, 0)
    vm.word(h + 0x58, grid_q8)
    vm.word(h + 0x5C, phase_q8)
    vm.byte(h + 0x60, 0)
    vm.byte(h + 0x63, h63)
    vm.word(h + 0x6C, 0)
    vm.word(h + 0x9C, m_mode)
    vm.word(h + 0xF0, 1)

    # VD double-buffer returned by 0x00B2869A
    vd_buf = 0x01AAF574
    vm.u.mem_write(vd_buf, bytes(0x50))
    vm.word(vd_buf + 0x2C, vd_sb)
    vm.word(vd_buf + 0x34, vd_fp)

    # Active Q slot (0x01AA05F8): idx=1 -> bic(1, 1)=0 -> slot 0 at +0x00
    q = c5r.Q_ADDR
    vm.u.mem_write(q, bytes(0x60))
    vm.byte(q + 0x00, 1)
    vm.byte(q + 0x04, 1)        # pending
    vm.word(q + 0x08, 67)       # id
    vm.word(q + 0x10, (-3) & 0xFFFFFFFF)  # relative step = -3
    _half(vm, q + 0x14, 0x0102)   # relative cmd
    vm.byte(q + 0x16, 0)
    vm.byte(q + 0x17, 0)        # budget output byte
    vm.word(q + 0x24, 0)
    vm.word(q + 0x28, c5r.Q_CALLBACK)

    # Stubs for hardware/OS services called inside 0x00B1987A, 0x00AF70E4, 0x00B18C32
    state = {
        'now': now_ticks,
        'dispatched_34': [],
        'alarm11': [],
        'orig_b2f8b4_calls': 0,
        'orig_af4e92_calls': 0,
    }

    def stub_b2f8b4(v):
        state['orig_b2f8b4_calls'] += 1
        v.ret(1 if gm_caps else 0)

    def stub_af4e92(v):
        state['orig_af4e92_calls'] += 1
        v.ret(16600)

    def stub_af4724(v):
        # Native ordinary cmd 0x34 TX: records budget byte [Q_slot+0x17]
        budget = v.read(q + 0x17, 1)[0]
        state['dispatched_34'].append(budget)
        v.ret(0)  # 0 == success

    def stub_af7356(v):
        d_ticks = v.u.reg_read(a.UC_ARM_REG_R1)
        alarm_ms = ((d_ticks >> 1) + 999) // 1000
        state['alarm11'].append((d_ticks, alarm_ms))
        v.ret(0)

    vm.boundaries = {
        0x00648F38: lambda v: v.ret(0),  # uITRON sns_ctx() -> task context
        0x00644D0C: lambda v: v.ret(0),  # uITRON lock acquire -> E_OK
        0x00645164: lambda v: v.ret(0),  # uITRON lock release -> E_OK
        0x00644E5C: lambda v: v.ret(0),
        0x00645244: lambda v: v.ret(0),
        0x00640580: lambda v: v.ret(0),
        0x00803750: lambda v: v.ret(state['now'] & 0xFFFFFFFF),
        0x00B2869A: lambda v: v.ret(vd_buf),
        0x00B2F8B4: stub_b2f8b4,
        0x00B2F860: lambda v: v.ret(1 if gm_caps else 0),
        0x00AF4E92: stub_af4e92,
        0x00B2DB0A: lambda v: v.ret(4),
        0x00B1E13E: lambda v: v.ret(0),
        0x00B1EB8A: lambda v: v.ret(0),
        0x00B0B2CA: lambda v: v.ret(0),
        0x00B0B262: lambda v: v.ret(0),
        0x00B0B282: lambda v: v.ret(0),
        0x00B0B2FC: lambda v: v.ret(0),
        0x00BDF3E2: lambda v: v.ret(0),
        0x00AF4724: stub_af4724,
        0x00AF7356: stub_af7356,
    }
    return vm, state


def _run_b1987a(vm, *, arg1: int = 1, arg2: int = 0):
    """Execute REAL 0x00B1987A(H, arg1, arg2, &out_flag, &out_delta)."""
    out_flag = 0x02150100
    out_delta = 0x02150104
    vm.word(out_flag, 0)
    vm.word(out_delta, 0)
    vm.word(t.STACK + 0, out_delta)  # 5th arg on stack ([r7, #8] inside B1987A)
    vm.run(0x00B1987A, c5r.H_ADDR, arg1, arg2, out_flag)
    h = c5r.H_ADDR
    cnt = t.word(vm, h + 0x20)
    active_idx = (1 - (cnt & 1)) & 1
    active_slot = t.word(vm, h + 0x18 + active_idx * 4)
    return {
        'active_slot': active_slot,
        'h18': t.word(vm, h + 0x18),
        'h1c': t.word(vm, h + 0x1C),
        'h20': cnt,
        'h24': t.word(vm, h + 0x24),
        'h30': t.word(vm, h + 0x30),
        'h34': t.word(vm, h + 0x34),
        'h3c': t.word(vm, h + 0x3C),
        'h40': t.word(vm, h + 0x40),
        'h4f': vm.read(h + 0x4F, 1)[0],
    }


def _run_af70e4(vm, *, h3c: int, h4f: int):
    """Execute REAL 0x00AF70E4(Q, h4f, h3c, &out_id, &out_step, &out_aux, &out_c)."""
    out_id = 0x02150120
    out_step = 0x02150124
    out_aux = 0x02150128
    out_c = 0x0215012C
    vm.word(t.STACK + 0, out_step)
    vm.word(t.STACK + 4, out_aux)
    vm.word(t.STACK + 8, out_c)
    return vm.run(0x00AF70E4, c5r.Q_ADDR, h4f, h3c, out_id)


class Route2C30Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = r2.BASE_FILE.read_bytes()
        (cls.image, cls.fb2_img, cls.m4fb_img, cls.m434_img, cls.m41d_img,
         cls.p1_img, cls.c5r_img, cls.e1_img, cls.l1_img, cls.route2,
         cls.sections, cls.all_spans, cls.c30_spans) = c30.assemble_c30(cls.base)

    def test_layout_single_sector_rollback_and_solid_boot_tables(self):
        with self.assertRaises(ValueError):
            c30.build(c30.DEFAULT)
        with self.assertRaises(ValueError):
            c30.build(ROOT / 'invalid', acknowledge_experimental=True)

        self.assertEqual(len(self.image), r2.SIZE)
        self.assertEqual(self.image[r2.ID_POS:r2.ID_POS + 16], bytes.fromhex(r2.PAIR_ID))
        self.assertEqual(r2.sha(self.image), c30.C30_SHA)

        # Exact bit-for-bit restoration to M4-34-FB2 using only c30_spans (all inside 0x00119000!)
        restored = bytearray(self.image)
        for lo, hi, _ in self.c30_spans:
            self.assertTrue(r2.PAGE <= lo < hi <= r2.PAGE + 4096)
            restored[lo - r2.BASE:hi - r2.BASE] = r2.at(self.fb2_img, lo, hi - lo)
        self.assertEqual(bytes(restored), self.fb2_img)

        # SOLID boot page tables in BOTH modes (0=DRAM, 1=OSPI-XIP) remain 100% untouched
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

        # Packaged build & exact 1-sector rollback to M4-34-FB2 + multi-stage rollbacks
        out = c30.OUT_ROOT / ('verify-' + uuid4().hex)
        meta = c30.build(out, acknowledge_experimental=True)
        self.addCleanup(shutil.rmtree, out)
        self.assertFalse(meta['hardware_ready'])
        self.assertEqual(meta['camera_writes'], 0)
        self.assertEqual(meta['overlay_sha256'], c30.C30_SHA)
        self.assertEqual(meta['rx_page_blank_tail_bytes'], 2)
        self.assertEqual([s['ospi'] for s in meta['sectors_vs_m434_fb2']], ['0x211000'])

        for prefix, key, target_img in (
            ('rollback-m434-fb2', 'sectors_vs_m434_fb2', self.fb2_img),
            ('rollback-m434-fb', 'sectors_vs_m434_fb', self.m4fb_img),
            ('rollback-route2', 'sectors_vs_route2', self.route2),
            ('rollback-90632c7', 'sectors_vs_90632c7', self.base),
        ):
            raw = bytearray((out / 'cpapp-b.ospi-bswap16.bin').read_bytes())
            for row in meta[key]:
                sector = int(row['ospi'], 16)
                pos = sector - r2.OSPI
                raw[pos:pos + 4096] = (out / prefix / f'nor_{sector:08x}.bin').read_bytes()
            self.assertEqual(r2.swap16(bytes(raw)), target_img, f'rollback mismatch for {prefix}')

    def test_c30_real_silicon_60hz_and_120hz_side_by_side_b1987a_and_af70e4(self):
        """Side-by-side M4-34-FB2 (baseline) vs C30 (fixed) real Thumb-2 replay of B1987A + AF70E4."""
        # --- Scenario A: EXACT live silicon Tick [11] state from hi30_c932_bal_1798114112.txt ---
        # Samyang 0xC932, 60 Hz indoor grid (4286), H+5C = 2048 (8 ms), H+4D = 1, BL[3E] = 0
        sb = 2871207329
        fp = 33366
        h1c = 2871267262
        now = sb + 6000  # 3 ms into VD (e = 6000 <= 21999)

        vm_base, st_base = _setup_c30_vm(
            self.fb2_img, lens_id=0xC932, bl_3e=0, grid_q8=4286, phase_q8=2048,
            h1c_slot=h1c, vd_sb=sb, vd_fp=fp, now_ticks=now, h30=25, h34=25, h4d=1,
        )
        r_base = _run_b1987a(vm_base)
        # Baseline MUST reproduce real silicon Tick [11] to the exact tick!
        self.assertEqual(r_base['active_slot'], h1c + 33484)  # +16.742 ms (+1 VD push!)
        self.assertEqual(r_base['h24'], h1c + 33484 - 16000)
        self.assertEqual(st_base['orig_b2f8b4_calls'], 1)

        vm_c30, st_c30 = _setup_c30_vm(
            self.image, lens_id=0xC932, bl_3e=0, grid_q8=4286, phase_q8=2048,
            h1c_slot=h1c, vd_sb=sb, vd_fp=fp, now_ticks=now, h30=25, h34=25, h4d=1,
        )
        r_c30 = _run_b1987a(vm_c30)
        # C30 MUST eliminate the +16.742 ms push AND preserve native 8 ms H+5C phase!
        self.assertEqual(r_c30['active_slot'], h1c)           # +0.00 ms push!
        self.assertEqual(r_c30['h24'], h1c - 16000)           # exact 8.00 ms native phase!
        self.assertEqual(r_c30['h30'], 12)
        self.assertEqual(r_c30['h34'], 12)
        self.assertEqual(r_c30['h3c'], now + 26000)           # now + 13 ms
        self.assertEqual(r_c30['h4f'], 1)
        self.assertEqual(st_c30['orig_b2f8b4_calls'], 0)

        # Dispatch cmd 0x34 1 ms later via REAL 0x00AF70E4
        st_c30['now'] = now + 2000
        rc_c30 = _run_af70e4(vm_c30, h3c=r_c30['h3c'], h4f=r_c30['h4f'])
        self.assertEqual(rc_c30, 1)
        self.assertEqual(st_c30['dispatched_34'], [11])       # 11 ms budget (D=12ms, L=1ms)
        self.assertEqual(st_c30['alarm11'], [(24000, 12)])    # 12 ms Alarm11
        self.assertEqual(st_c30['orig_af4e92_calls'], 0)

        # --- Scenario B: 120 Hz fast-shutter grid (2143), H+5C = 3584 (14 ms), Sigma 0xC583 & Samyang 0xC932 ---
        # Mirrors afc30_v2_1797654306.txt: H1C is 27.64 ms (55280 ticks) ahead of planning now.
        # Verify across ALL 3 VD phases: early (e=3 ms -> +2 grids), mid (e=8 ms -> +1 grid), late (e=12 ms > 21999 -> +3 grids).
        sb120 = 3530155976
        for lens_id, bl_3e in ((t.SIG, 1), (t.SAM, 0)):
            for e_ticks, expected_base_grids in ((6000, 2), (16000, 1), (24000, 3)):
                now120 = sb120 + e_ticks
                h1c120 = now120 + 55280    # +27.64 ms ahead (ideal 30 fps slot)

                vm_b, _ = _setup_c30_vm(
                    self.fb2_img, lens_id=lens_id, bl_3e=bl_3e, grid_q8=2143, phase_q8=3584,
                    h1c_slot=h1c120, vd_sb=sb120, vd_fp=33366, now_ticks=now120, h30=25, h34=25,
                )
                rb = _run_b1987a(vm_b)
                self.assertEqual(
                    rb['active_slot'] - h1c120, 16742 * expected_base_grids,
                    f'baseline push mismatch lens={lens_id:#x} e={e_ticks}',
                )

                vm_f, st_f = _setup_c30_vm(
                    self.image, lens_id=lens_id, bl_3e=bl_3e, grid_q8=2143, phase_q8=3584,
                    h1c_slot=h1c120, vd_sb=sb120, vd_fp=33366, now_ticks=now120, h30=25, h34=25,
                )
                rf = _run_b1987a(vm_f)
                # C30 holds exact 30 fps slot H1C (+0.00 ms) across ALL VD phases and preserves exact 14 ms phase!
                self.assertEqual(rf['active_slot'], h1c120)
                self.assertEqual(rf['h24'], h1c120 - 28000)
                self.assertEqual(rf['h3c'], now120 + 26000)

                # Consumer recompute (B197C8 -> B1987A) arriving 8 ms later (still 19.64 ms before H1C)
                st_f['now'] = now120 + 16000
                rf2 = _run_b1987a(vm_f, arg1=1)
                self.assertEqual(rf2['active_slot'], h1c120)      # STILL zero VD push!
                self.assertEqual(rf2['h24'], h1c120 - 28000)
                self.assertEqual(rf2['h3c'], st_f['now'] + 26000)

                # Dispatch cmd 0x34 0.5 ms after consumer recompute
                st_f['now'] += 1000
                rc_f = _run_af70e4(vm_f, h3c=rf2['h3c'], h4f=rf2['h4f'])
                self.assertEqual(rc_f, 1)
                self.assertEqual(st_f['dispatched_34'], [11])     # floor((25000-2000)/2000) = 11 ms
                self.assertEqual(st_f['alarm11'], [(25000, 13)])

    def test_c30_hold_zero_and_large_defocus_fallback(self):
        """Stationary HOLD (0/0) stays at 30 fps; large defocus pulls (42/42) fall back untouched."""
        sb = 3530155976
        now = sb + 16000
        h1c = now + 55280

        # Stationary HOLD (H30=0, H34=0): stays 0/0, zero VD push
        vm_h, st_h = _setup_c30_vm(
            self.image, lens_id=0xC583, grid_q8=2143, phase_q8=3584,
            h1c_slot=h1c, vd_sb=sb, vd_fp=33366, now_ticks=now, h30=0, h34=0,
        )
        rh = _run_b1987a(vm_h)
        self.assertEqual(rh['active_slot'], h1c)
        self.assertEqual((rh['h30'], rh['h34']), (0, 0))
        self.assertEqual(st_h['orig_b2f8b4_calls'], 0)

        # Large defocus pull (H30=42, H34=42): MUST fall back 100% identically to baseline!
        vm_b, st_b = _setup_c30_vm(
            self.fb2_img, lens_id=0xC583, grid_q8=2143, phase_q8=3584,
            h1c_slot=h1c, vd_sb=sb, vd_fp=33366, now_ticks=now, h30=42, h34=42,
        )
        rb = _run_b1987a(vm_b)
        st_b['now'] = now + 2000
        rc_b = _run_af70e4(vm_b, h3c=rb['h3c'], h4f=rb['h4f'])

        vm_f, st_f = _setup_c30_vm(
            self.image, lens_id=0xC583, grid_q8=2143, phase_q8=3584,
            h1c_slot=h1c, vd_sb=sb, vd_fp=33366, now_ticks=now, h30=42, h34=42,
        )
        rf = _run_b1987a(vm_f)
        st_f['now'] = now + 2000
        rc_f = _run_af70e4(vm_f, h3c=rf['h3c'], h4f=rf['h4f'])

        self.assertEqual(rf, rb)
        self.assertEqual(rc_f, rc_b)
        self.assertEqual(st_f['orig_b2f8b4_calls'], 1)
        self.assertEqual(st_f['orig_af4e92_calls'], 1)
        self.assertEqual(st_f['dispatched_34'], st_b['dispatched_34'])
        self.assertEqual(st_f['alarm11'], st_b['alarm11'])

    def test_c30_b18c32_next_cap_exclusion_eliminates_extra_vd_wait(self):
        """Feed real B1987A output directly into real 0x00B18C32 (NextCapExclusion) in Unicorn."""
        sb = 3530155976
        now = sb + 6000    # 3 ms into VD (matches real silicon Tick [11] phase)
        h1c = now + 55280  # +27.64 ms ahead

        def run_exclusion(img):
            vm, st = _setup_c30_vm(
                img, lens_id=0xC583, grid_q8=2143, phase_q8=3584,
                h1c_slot=h1c, vd_sb=sb, vd_fp=33366, now_ticks=now, h30=25, h34=25,
            )
            r = _run_b1987a(vm)
            # Simulate focus finished 4 ms later (H back to STATE_NONE); NextCapExclusion checks
            # remaining grids from now+12ms with lead=2138 Q8 ms, grid=2143 Q8 ms.
            vm.word(c5r.H_ADDR + 0x00, c5r.STATE_NONE)

            # Check right at t = h1c - 18000 ticks (9 ms before ideal 30 fps exposure):
            # With lead = 2138 (~8.35 ms) + 5 ms margin, C30 is ready (<= 1 grid), while
            # baseline's pushed slot (h1c + 16.74 ms) forces +2 extra grids (+16.74 ms)!
            st['now'] = h1c - 18000
            out_n = 0x02150140
            vm.word(out_n, 0xDEAD)
            vm.run(0x00B18C32, c5r.H_ADDR, 2138, 2143, out_n)
            return r['active_slot'], t.word(vm, out_n)

        slot_b, n_b = run_exclusion(self.fb2_img)
        slot_f, n_f = run_exclusion(self.image)
        self.assertEqual(slot_b - slot_f, 33484)
        self.assertGreaterEqual(n_b - n_f, 2)  # Baseline forces >= 2 extra 8.37 ms grids (+16.74 ms)!

    def test_gm_zero_diff_65536_lens_id_exhaust_and_negative_matrix(self):
        """Exhaustively test all 65,536 lens IDs + complete C30_GUARD negative matrix."""
        vm, _ = _setup_c30_vm(self.image, lens_id=t.SIG, grid_q8=2143, phase_q8=3584)
        self.assertEqual(vm.run(c30.C30_GUARD), 1)

        # Exhaustive 65,536 lens ID scan through C30_GUARD (Route 2 + C30_IDENTITY + C30_GUARD)
        allowed = []
        for lid in range(0x10000):
            vm.u.mem_write(r2.LIF + 43, struct.pack('<H', lid))
            if vm.run(c30.C30_GUARD) == 1:
                allowed.append(lid)
        self.assertEqual(allowed, [0xC583, 0xC932])

        # Test Sync clone pointer support
        vm_clone, _ = _setup_c30_vm(self.image, lens_id=t.SIG, sync_ptr=SYNC_CLONE)
        self.assertEqual(vm_clone.run(c30.C30_GUARD), 1)

        # Negative matrix: every single disqualifier MUST return 0
        neg_cases = [
            ('gm_807d', dict(lens_id=t.GM, gm_caps=True)),
            ('sync_120fps', dict(sync_ms=8)),
            ('sync_60fps', dict(sync_ms=16)),
            ('sync_20fps', dict(sync_ms=50)),
            ('sync_15fps', dict(sync_ms=66)),
            ('af_s', dict(af_mode=1)),
            ('null_sync', dict(sync_ptr=0)),
            ('mode_0', dict(m_mode=0)),
            ('mode_2', dict(m_mode=2)),
            ('mode_4', dict(m_mode=4)),
            ('bad_grid_8572', dict(grid_q8=8572)),
            ('bad_phase_4096', dict(phase_q8=4096)),
            ('samyang_h4a_no_3e', dict(lens_id=t.SAM, h4a=1, bl_3e=0)),
        ]
        for label, kw in neg_cases:
            v, _ = _setup_c30_vm(self.image, **kw)
            self.assertEqual(v.run(c30.C30_GUARD), 0, f'expected reject for {label}')

        # Additional flag mutators
        for label, mutate in (
            ('bl_34_0', lambda v: v.byte(l1.BL_ADDR + 0x34, 0)),
            ('bl_19_0', lambda v: v.byte(l1.BL_ADDR + 0x19, 0)),
            ('bl_43_1', lambda v: v.byte(l1.BL_ADDR + 0x43, 1)),
            ('bl_4a_1', lambda v: v.byte(l1.BL_ADDR + 0x4A, 1)),
            ('bl_6b_1', lambda v: v.byte(l1.BL_ADDR + 0x6B, 1)),
            ('z_flag_1', lambda v: v.byte(e1.Z_FLAG_ADDR, 1)),
            ('c1_flag_1', lambda v: v.byte(e1.FP_C1_ADDR, 1)),
            ('s0_uart_closed', lambda v: v.byte(c5r.S0_ADDR + 0x15, 0)),
            ('h_f0_0', lambda v: v.word(c5r.H_ADDR + 0xF0, 0)),
            ('h_14_bad', lambda v: _half(v, c5r.H_ADDR + 0x14, 0x0100)),
            ('h_4c_1', lambda v: v.byte(c5r.H_ADDR + 0x4C, 1)),
            ('h_4e_1', lambda v: v.byte(c5r.H_ADDR + 0x4E, 1)),
            ('h_60_1', lambda v: v.byte(c5r.H_ADDR + 0x60, 1)),
            ('h_54_nz', lambda v: v.word(c5r.H_ADDR + 0x54, 1)),
            ('h_6c_nz', lambda v: v.word(c5r.H_ADDR + 0x6C, 1)),
        ):
            v, _ = _setup_c30_vm(self.image)
            mutate(v)
            self.assertEqual(v.run(c30.C30_GUARD), 0, f'expected reject for {label}')

        # GM 0x807D full B1987A + AF70E4 execution MUST be 100% identical to baseline!
        vm_gm_b, st_gm_b = _setup_c30_vm(self.fb2_img, lens_id=t.GM, gm_caps=True)
        r_gm_b = _run_b1987a(vm_gm_b)
        vm_gm_f, st_gm_f = _setup_c30_vm(self.image, lens_id=t.GM, gm_caps=True)
        r_gm_f = _run_b1987a(vm_gm_f)
        self.assertEqual(r_gm_f, r_gm_b)
        self.assertEqual(st_gm_f['orig_b2f8b4_calls'], 1)

    def test_120fps_m434_fb2_and_c5r_zero_regression(self):
        """Verify 120 fps M4-34-FB2 and C5R code paths remain 100% intact on C30 image."""
        # Exact byte equality across all M4-34-FB2 RX functions (M41D, M434_TX, M4FB_3D7A/0688/FLAG13)
        for lo, hi in (
            (0x00119E00, 0x00119FFE),  # C5R_TIER + P1 + M41D + M434_TX + M4FB stubs
            (0x001198D0, 0x0011994A),  # L1_GUARD
            (0x00119650, 0x00119744),  # C5R_GUARD
            (0x001197A0, 0x00119836),  # L1_ENTRY + C5R_QGUARD
            (0x00119B80, 0x00119C7E),  # E1_GUARD + E1_WRAP
        ):
            self.assertEqual(r2.at(self.image, lo, hi - lo), r2.at(self.fb2_img, lo, hi - lo),
                             f'unexpected diff in preserved RX region {lo:#x}..{hi:#x}')

        # Verify 120 fps M=4 M434_TX zero-drop relative enqueue still works identically on C30 image
        vm_120, st_120 = m434_tests._setup_m434_transport_vm(
            self.image, t.SIG, prio=2, cadence=8, s0_16=0, odd_vd=1, s0_24=2
        )
        fb2_tests._set_fifo_indices(vm_120, wr=2, rd=0)
        enq_calls = []
        vm_120.boundaries[c30.m434.TYPE2_ENQUEUE_FN] = lambda v: (
            enq_calls.append((v.read(v.u.reg_read(a.UC_ARM_REG_R0), 24),
                              v.u.reg_read(a.UC_ARM_REG_R1))),
            v.ret(0),
        )
        vm_120.run(0x00AF3424, (-9) & 0xFFFF, 0, 0, 0)
        self.assertEqual(st_120['af12ca'], [])
        self.assertEqual(len(enq_calls), 1)
        self.assertEqual(enq_calls[0][0][:6], bytes([0x34, 0xF7, 0xFF, 0x00, 0x06, c30.m434.CMD34_BUDGET_MS]))

        # Verify 120 fps C5R_TIME + C5R_SEND (Mode 1, AF priority) still work identically on C30 image
        now = 0x10000000
        vm_c5_b = t.setup(self.fb2_img, t.SIG)
        vm_c5_f = t.setup(self.image, t.SIG)
        self.assertEqual(
            c5r_tests.run_time_site(vm_c5_f, 120, now=now, grid_ts=now + c5r_tests.GRID, step=-6),
            c5r_tests.run_time_site(vm_c5_b, 120, now=now, grid_ts=now + c5r_tests.GRID, step=-6),
        )
        vm_c5s_b = t.setup(self.fb2_img, t.SIG)
        vm_c5s_f = t.setup(self.image, t.SIG)
        self.assertEqual(
            c5r_tests.run_send_site(vm_c5s_f, 120, d_ticks=c5r_tests.GRID, base_ts=now, grid_ts=now + c5r_tests.GRID, step=-6),
            c5r_tests.run_send_site(vm_c5s_b, 120, d_ticks=c5r_tests.GRID, base_ts=now, grid_ts=now + c5r_tests.GRID, step=-6),
        )

        # Verify 120 fps C5R_TIME miss (step=-128) falls through C30_GUARD cleanly to native B2F8B4!
        vm_miss, st_miss = _setup_c30_vm(self.image, lens_id=t.SIG, sync_ms=8, h30=25, h34=25)
        r_miss = _run_b1987a(vm_miss)
        self.assertEqual(st_miss['orig_b2f8b4_calls'], 1)
        self.assertEqual(r_miss['h30'], 25)  # untouched!


if __name__ == '__main__':
    unittest.main()
