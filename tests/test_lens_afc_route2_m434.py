"""Offline acceptance tests for Route 2 + L1 + E1 + C5R + P1 + M4-1D + M4-34.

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
import lens_route2_replay as t
import test_lens_afc_route2_l1 as l1_tests
import test_lens_afc_route2_e1 as e1_tests
import test_lens_afc_route2_c5r as c5r_tests


QUE_ADDR = 0x01A9B0FC
TX_DESC_BUF = 0x02250000
UART_HW_BUF = 0x02270000


def _setup_m434_transport_vm(
    image: bytes,
    ident: int,
    prio: int = 2,
    *,
    cadence: int = 8,
    mode_m: int = 4,
    s0_15: int = 1,
    s0_16: int = 0,
    s0_21: int = 0,
    s0_24: int = 0,
    s0_34: int = 0,
    odd_vd: int = 0,
    que_nonempty: bool = False,
    bl_34: int | None = None,
    now_us: int = 5000000,
    stub_af12ca: bool = True,
):
    """Initialize real captured lens state + State 0x11 Type 2 transport structures."""
    vm = t.setup(image, ident)

    # M4-1D / M4-34 active state
    vm.u.mem_write(0x013B5128, bytes([0, 0, 8, 0]) + struct.pack('<I', 0x01BCB1B2))
    vm.u.mem_write(0x01BCB1B2, bytes(8 * 15))
    vm.byte(0x01BCB182, 0)
    vm.byte(0x01BCB183, 0)
    vm.byte(0x01BCB185, 0)
    vm.byte(0x01BD0D96, 0)
    vm.byte(0x01BCAF9D, 0)
    vm.byte(0x01BCB297, 0)
    vm.byte(m41d.B1D_BLK_ADDR, 0)
    vm.word(m41d.MODE_ADDR, mode_m)
    vm.word(p1.SYNC_PTR_ADDR, p1.SYNC_MAIN_ADDR)
    vm.word(p1.SYNC_AFC_PRIO_ADDR, prio)
    vm.word(t.SYNC + 0x1E18, cadence)
    vm.byte(m434.ODD_VD_FLAG_ADDR, odd_vd)
    if bl_34 is not None:
        vm.byte(t.BL + 0x34, bl_34)

    # Double-buffered M=4 focus queue at 0x01AA0478 and history ring at 0x01AA0504
    vm.u.mem_write(0x01AA0478, bytes(0x90))
    vm.word(0x01AA0478 + 0x80, 0x01AA0478)
    vm.word(0x01AA0478 + 0x84, 0x01AA04B8)
    vm.u.mem_write(0x01AA0504, bytes(0xF0))
    vm.word(0x01AA0504 + 0x00, 0x01AA0540)
    vm.word(0x01AA0504 + 0x04, 8)
    vm.word(0x01AA0504 + 0x10, 0)
    vm.word(0x01AA0504 + 0x14, 0xFFFFFFFF)
    vm.word(0x01AA0504 + 0x18, 0xFFFFFFFF)
    vm.word(0x01AA0504 + 0x28, 0x01AA0540)

    # VD timing struct at 0x01AAF610 (B286E4)
    vm.u.mem_write(0x01AAF610, bytes(0x30))
    vm.word(0x01AAF610 + 0x28, 0)
    vm.word(0x01AAF610 + 0x14 + 0x04, now_us)
    vm.word(0x01AAF610 + 0x14 + 0x0C, 8333 if cadence == 8 else 16666)
    vm.word(0x01AA07F4, 0x00A186D1)
    vm.word(0x01AA07F8, 0x00A186DF)

    # S0 & 16-slot Type 2 async queue (matches build/af15-sim/transport.py)
    vm.word(m434.S0_ADDR + 0x10, 4)
    vm.byte(m434.S0_ADDR + 0x15, s0_15)
    vm.byte(m434.S0_ADDR + 0x16, s0_16)
    vm.byte(m434.S0_ADDR + 0x20, 0)
    vm.byte(m434.S0_ADDR + 0x21, s0_21)
    vm.word(m434.S0_ADDR + 0x24, s0_24)
    vm.word(m434.S0_ADDR + 0x34, s0_34)
    vm.word(m434.S0_ADDR + 0x3C, 0)
    vm.word(m434.S0_ADDR + 0x40, 0)

    vm.u.mem_write(QUE_ADDR, bytes(0x64))
    for i in range(16):
        vm.word(QUE_ADDR + 4 * i, 0x02208000 + 0x480 * i)
    if que_nonempty:
        vm.byte(QUE_ADDR + 0x61, 1)

    for addr, val in (
        (0x013AF810, 0x02200000),
        (0x013B24D4, 0x02201000),
        (0x01A9AFCC, 0x02240000),
        (0x01A9AFD0, 0x02241000),
        (0x013B23D8, 0x02260000),
        (0x013B23E4, 0),
        (0x02260000, TX_DESC_BUF),
        (0x017DC474, 0x02200000),
        (0x013B24A8, 0x5000),
        (0x01A9AFD8, UART_HW_BUF),
    ):
        vm.word(addr, val)
    vm.byte(0x01BCAFB5, 14)
    vm.byte(0x01A9AFF0 + 0x26, 14)
    vm.byte(0x01A9AFF3, 255)

    state = {
        'clock': now_us,
        'jobs': [],
        'job_cursor': 0,
        'tx': [],
        'af12ca': [],
        'cb_a93858': 0,
        'b190c8': [],
        'forbidden': [],
        'unsub': [],
        't_start': [],
        't_cancel': 0,
        'errors': [],
    }

    def enqueue_job(v):
        ptr = v.u.reg_read(a.UC_ARM_REG_R1)
        fn = t.word(v, ptr + 8) & ~1
        if fn == 0x00457EE0:
            state['jobs'].append(v.u.reg_read(a.UC_ARM_REG_R2))
        else:
            state['jobs'].append(('other', fn, v.u.reg_read(a.UC_ARM_REG_R2)))
        v.ret(0)

    def uart_driver(v):
        ln = int.from_bytes(v.read(UART_HW_BUF + 1, 2), 'little')
        state['tx'].append(v.read(UART_HW_BUF, ln))
        v.ret(0)

    for pc in (
        0x00648F38, 0x00644D0C, 0x00645164, 0x00644E5C, 0x00645244, 0x0063C790, 0x00640580,
        0x00BDF3E2, 0x00B0B218, 0x00B0B246, 0x00B0B262, 0x00B0B2CA, 0x00B0B2FC, 0x00AE864C,
        0x00431158, 0x00B2B11E, 0x00A93A52, 0x00B2B1A6, 0x00411AB0, 0x00A97FEA, 0x00A92F54,
        0x00ADA102, 0x00AD9E98, 0x00C969D6, 0x005D7644, 0x00B282DC, 0x00C95928, 0x00C95986,
    ):
        vm.boundaries[pc] = lambda v: v.ret(0)

    vm.boundaries.update({
        0x00803750: lambda v: v.ret(state['clock']),
        0x00A254F0: lambda v: v.ret(28),
        0x00A93858: lambda v: (state.__setitem__('cb_a93858', state['cb_a93858'] + 1), v.ret(0)),
        0x0040CC6C: lambda v: (
            state['unsub'].append((v.u.reg_read(a.UC_ARM_REG_R0), v.u.reg_read(a.UC_ARM_REG_R1))),
            v.ret(0),
        ),
        0x00566464: enqueue_job,
        0x00AD91B8: lambda v: v.ret(TX_DESC_BUF),
        0x00ADA9A4: lambda v: v.ret(0x4000),
        0x005D77C8: uart_driver,
        0x00B2A2A2: lambda v: (
            state['t_start'].append((v.u.reg_read(a.UC_ARM_REG_R0), v.u.reg_read(a.UC_ARM_REG_R1))),
            v.ret(0),
        ),
        0x00B2A2A6: lambda v: (state.__setitem__('t_cancel', state['t_cancel'] + 1), v.ret(0)),
        0x00450B2C: lambda v: (state['errors'].append(v.u.reg_read(a.UC_ARM_REG_R0)), v.ret(0)),
        0x00B190C8: lambda v: (state['b190c8'].append(v.u.reg_read(a.UC_ARM_REG_R0)), v.ret(0)),
        0x00435E90: lambda v: (state['forbidden'].append('cmd_0x43'), v.ret(0)),
        0x00AF3322: lambda v: (state['forbidden'].append('cmd_0x6B'), v.ret(0)),
        0x00B18C32: lambda v: (state['forbidden'].append('FocusWait'), v.ret(0)),
    })
    if stub_af12ca:
        vm.boundaries[0x00AF12CA] = lambda v: (
            state['af12ca'].append(v.read(v.u.reg_read(a.UC_ARM_REG_R0), 5)),
            v.ret(0),
        )
    return vm, state


def _drain_uart_events(vm, state):
    while state['job_cursor'] < len(state['jobs']):
        ev = state['jobs'][state['job_cursor']]
        state['job_cursor'] += 1
        if ev in (2, 12):
            vm.run(0x00457EE0, ev, count=30000)


def _sim_type2_rx(vm, rx_payload: bytes):
    """Feed a synthetic Type 2 lens reply into real CP 0x0045172C..0x004518EA."""
    # TX DMA completion ISR clears [S0+0x21] before the lens replies
    vm.byte(m434.S0_ADDR + 0x21, 0)
    rx_pool = 0x013B23B8
    rec = 0x02280000
    data = 0x02280400
    sp = t.STACK - 0x1000
    vm.u.mem_write(rec, bytes(0x324))
    vm.word(rx_pool, rec)
    vm.word(rx_pool + 4, 1)
    vm.word(rec + 4, len(rx_payload))
    vm.word(rec + 12, 1)
    vm.u.mem_write(data, rx_payload)
    vm.run(0x00B26D96, 0, data, 0)
    vm.u.mem_write(sp + 0x3F8, bytes(8))
    vm.byte(sp + 0x3F8, 2)
    vm.word(sp + 0x7B8, data)
    t.regs(vm, sp=sp, r9=0)

    def stop(cpu, pc, n, d):
        if pc == 0x004518EA:
            cpu.emu_stop()

    hk = vm.u.hook_add(uc.UC_HOOK_CODE, stop)
    try:
        vm.u.emu_start(0x0045172D, 0x00451A70, count=10000)
    finally:
        vm.u.hook_del(hk)
    if vm.u.reg_read(a.UC_ARM_REG_PC) != 0x004518EA:
        raise AssertionError(f'Type 2 RX stopped unexpectedly at {vm.u.reg_read(a.UC_ARM_REG_PC):#x}')


class Route2M434Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = r2.BASE_FILE.read_bytes()
        (cls.image, cls.m41d_img, cls.p1_img, cls.c5r_img, cls.e1_img, cls.l1_img,
         cls.route2, cls.sections, cls.all_spans, cls.m434_spans) = m434.assemble_m434(cls.base)

    def test_layout_rollback_and_solid_boot_tables(self):
        with self.assertRaises(ValueError):
            m434.build(m434.DEFAULT)
        with self.assertRaises(ValueError):
            m434.build(ROOT / 'invalid', acknowledge_experimental=True)

        self.assertEqual(len(self.image), r2.SIZE)
        self.assertEqual(self.image[r2.ID_POS:r2.ID_POS + 16], bytes.fromhex(r2.PAIR_ID))
        self.assertEqual(r2.sha(self.image), m434.M434_SHA)

        # Exact inverse back to M4-1D v1 using only M4-34 spans
        restored_m41d = bytearray(self.image)
        for lo, hi, _ in self.m434_spans:
            restored_m41d[lo - r2.BASE:hi - r2.BASE] = r2.at(self.m41d_img, lo, hi - lo)
        self.assertEqual(bytes(restored_m41d), self.m41d_img)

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

        # Packaged build & 2-sector rollback to M4-1D v1 + 4-sector rollback to P1
        out = m434.OUT_ROOT / ('verify-' + uuid4().hex)
        meta = m434.build(out, acknowledge_experimental=True)
        self.addCleanup(shutil.rmtree, out)
        self.assertFalse(meta['hardware_ready'])
        self.assertEqual(meta['camera_writes'], 0)
        self.assertEqual(meta['overlay_sha256'], m434.M434_SHA)
        self.assertEqual(meta['m434_added_rx_bytes'], 152)
        self.assertEqual(meta['changed_bytes_vs_m41d'], 138)
        self.assertEqual(meta['rx_page_blank_tail_bytes'], 72)
        self.assertEqual([s['ospi'] for s in meta['sectors_vs_m41d']], ['0x211000', '0x52d000'])
        self.assertEqual([s['ospi'] for s in meta['sectors_vs_p1']],
                         ['0x211000', '0x52d000', '0xb8a000', '0xbee000'])

        for prefix, key, target_img in (
            ('rollback-m41d', 'sectors_vs_m41d', self.m41d_img),
            ('rollback-p1', 'sectors_vs_p1', self.p1_img),
        ):
            raw = bytearray((out / 'cpapp-b.ospi-bswap16.bin').read_bytes())
            for item in meta[key]:
                sec = int(item['ospi'], 0)
                pos = sec - r2.OSPI
                self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['after'])
                raw[pos:pos + 4096] = (out / f'{prefix}/nor_{sec:08x}.bin').read_bytes()
                self.assertEqual(r2.sha(raw[pos:pos + 4096]), item['before'])
            self.assertEqual(r2.swap16(bytes(raw)), target_img)

    def test_gm_zero_diff_and_existing_stages_intact(self):
        # GM 100 Macro: bit-for-bit zero difference across 4 rates x 3 priorities x 3 APSR flags
        for fps in (15, 30, 60, 120):
            for prio in (0, 1, 2):
                for flags in (0x00000000, 0xA80A0000, 0xF80F0000):
                    vm_p1 = t.setup(self.p1_img, t.GM)
                    vm_cur = t.setup(self.image, t.GM)
                    vm_p1.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    vm_cur.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    self.assertEqual(
                        l1_tests.run_selector(vm_cur, fps, flags=flags),
                        l1_tests.run_selector(vm_p1, fps, flags=flags),
                        f'GM selector diff at {fps} fps prio={prio} flags={flags:#x}',
                    )
                    vm_cur.word(m41d.MODE_ADDR, 4)
                    vm_cur.word(t.SYNC + 0x1E18, 8)
                    self.assertEqual(vm_cur.run(m41d.M41D_A92512), vm_p1.run(m41d.ORIG_A92512_CALLEE))
                    self.assertEqual(vm_cur.run(m41d.M41D_AF65F4), vm_p1.run(m41d.ORIG_AF65F4_CALLEE))

        # Direct 0x00435E0C call on GM in State 0x11 must fall through to native 0x00AF12CA
        for prio in (0, 1, 2):
            vm, st = _setup_m434_transport_vm(self.image, t.GM, prio=prio, s0_16=0, odd_vd=0)
            vm.run(0x00435E0C, 6907, 0, 0, 0)
            _drain_uart_events(vm, st)
            self.assertEqual(st['tx'], [])
            self.assertEqual(st['af12ca'], [bytes([0x1D, 0xFB, 0x1A, 0x00, 0x00])])

        # Sigma & Samyang selector (L1/P1) & E1/C5R hooks remain identical to P1
        for ident in (t.SIG, t.SAM):
            for fps in (15, 30, 60, 120):
                for prio in (0, 1, 2):
                    vm_p1 = t.setup(self.p1_img, ident)
                    vm_cur = t.setup(self.image, ident)
                    vm_p1.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    vm_cur.word(p1.SYNC_AFC_PRIO_ADDR, prio)
                    self.assertEqual(
                        l1_tests.run_selector(vm_cur, fps),
                        l1_tests.run_selector(vm_p1, fps),
                    )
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

    def test_m434_guard_yield_fallback_and_65536_lens_id_exhaust(self):
        # Yield cases: active State 0x11 M=4 but bus busy / odd VD / UART closed -> neither TX nor AF12CA
        yield_cases = [
            ('odd_vd_1_yields_to_cmd35', dict(odd_vd=1)),
            ('s0_15_uart_closed', dict(s0_15=0)),
            ('s0_21_tx_dma_busy', dict(s0_21=1)),
            ('s0_24_type2_inflight_1', dict(s0_24=1)),
            ('s0_24_type2_inflight_2', dict(s0_24=2)),
            ('s0_34_type3_inflight', dict(s0_34=1)),
            ('async_queue_nonempty', dict(que_nonempty=True)),
        ]
        for label, kw in yield_cases:
            vm, st = _setup_m434_transport_vm(self.image, t.SIG, prio=2, s0_16=0, **kw)
            vm.run(0x00AF3326, 6907, 0, 0, 0)
            _drain_uart_events(vm, st)
            self.assertEqual(st['tx'], [], f'{label}: unexpected TX')
            self.assertEqual(st['af12ca'], [], f'{label}: unexpected AF12CA')
            self.assertEqual(st['jobs'], [], f'{label}: unexpected jobs')

        # Fallback cases: must tail-call original 0x00AF12CA (zero cmd 0x34 TX)
        fallback_cases = [
            ('s0_16_type1_active', t.SIG, dict(prio=2, s0_16=1)),
            ('af_prio_0_untouched', t.SIG, dict(prio=0, s0_16=0)),
            ('bl34_absent_never_forge', t.SIG, dict(prio=2, s0_16=0, bl_34=0)),
            ('mode_M1_untouched', t.SIG, dict(prio=2, mode_m=1, s0_16=0)),
            ('mode_M7_untouched', t.SIG, dict(prio=2, mode_m=7, s0_16=0)),
            ('rate_30fps_untouched', t.SIG, dict(prio=2, cadence=33, s0_16=0)),
            ('rate_15fps_untouched', t.SIG, dict(prio=2, cadence=66, s0_16=0)),
            ('gm_807d_untouched', t.GM, dict(prio=2, s0_16=0)),
        ]
        for label, ident, kw in fallback_cases:
            vm, st = _setup_m434_transport_vm(self.image, ident, **kw)
            vm.run(0x00435E0C, 6907, 0, 0, 0)
            _drain_uart_events(vm, st)
            self.assertEqual(st['tx'], [], f'{label}: unexpected TX')
            self.assertEqual(st['af12ca'], [bytes([0x1D, 0xFB, 0x1A, 0x00, 0x00])], f'{label}: missing AF12CA')

        # Exhaustive 65,536 lens ID sweep across priorities 0, 1, 2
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

    def test_m434_all_modes_concurrent_35_3e_rx_and_null_cb_timeout(self):
        for ident in (t.SIG, t.SAM):
            for prio in (2, 1):
                for cadence in (8, 16):  # 120 fps and 60 fps
                    # (a) type=0 absolute -> flags=0x00, concurrent cmd 0x35 (+ 0x3E on Sigma), real RX
                    vm, st = _setup_m434_transport_vm(self.image, ident, prio=prio, cadence=cadence, s0_16=0, odd_vd=0)
                    vm.run(0x00AF3326, 6907, 0, 0, 0)
                    _drain_uart_events(vm, st)
                    self.assertEqual(st['af12ca'], [])
                    self.assertEqual(st['forbidden'], [])
                    self.assertEqual(st['errors'], [])
                    self.assertEqual(len(st['tx']), 1)
                    frm = st['tx'][0]
                    self.assertEqual(len(frm), 32)
                    self.assertEqual(frm[:5], bytes([0xF0, 0x20, 0x00, 0x02, 0x00]))
                    self.assertEqual(frm[5:11], bytes([0x34, 0xFB, 0x1A, 0x00, 0x00, m434.CMD34_BUDGET_MS]))
                    self.assertEqual(frm[11:29], bytes(18))
                    self.assertEqual(frm[-1], 0x55)
                    self.assertEqual(t.word(vm, m434.S0_ADDR + 0x24), 2)
                    self.assertEqual(t.word(vm, m434.S0_ADDR + 0x3C), 0x34)
                    self.assertEqual(t.word(vm, m434.S0_ADDR + 0x40), 0)

                    # Enqueue concurrent cmd 0x35 (and cmd 0x3E on Sigma only) while cmd 0x34 is in-flight
                    p35, p3e = 0x02281000, 0x02281020
                    vm.u.mem_write(p35, bytes([0x35, 0x00]))
                    self.assertEqual(vm.run(m434.TYPE2_ENQUEUE_FN, p35, 0x00B21ED1), 0)
                    if ident == t.SIG:
                        vm.u.mem_write(p3e, bytes([0x3E, 0x12, 0x34, 0, 0, 0, 0, 0, 0]))
                        self.assertEqual(vm.run(m434.TYPE2_ENQUEUE_FN, p3e, 0x00B21ED1), 0)

                    # Lens ACKs cmd 0x34 -> real Type 2 RX clears [S0+0x24]=0, skips NULL cb, drains 0x35!
                    _sim_type2_rx(vm, bytes([0x34, 0x00, 0xFB, 0x1A]) + bytes(20))
                    self.assertEqual(t.word(vm, m434.S0_ADDR + 0x24), 0)
                    self.assertEqual(st['t_cancel'], 1)
                    self.assertEqual(st['b190c8'], [])
                    _drain_uart_events(vm, st)
                    self.assertEqual(len(st['tx']), 2)
                    self.assertEqual(st['tx'][1][5:7], bytes([0x35, 0x00]))
                    self.assertEqual(t.word(vm, m434.S0_ADDR + 0x3C), 0x35)
                    self.assertEqual(t.word(vm, m434.S0_ADDR + 0x40), 0x00B21ED1)

                    if ident == t.SIG:
                        # ACK cmd 0x35 -> auto-drains queued cmd 0x3E!
                        vm.boundaries[0x00B21ED0] = lambda v: v.ret(0)
                        _sim_type2_rx(vm, bytes([0x35]) + bytes(39))
                        _drain_uart_events(vm, st)
                        self.assertEqual(len(st['tx']), 3)
                        self.assertEqual(st['tx'][2][5:8], bytes([0x3E, 0x12, 0x34]))

            # (b) type=2 relative (+40 = 0x0028 -> flags = 0x2E & 0xC7 = 0x06)
            vm2, st2 = _setup_m434_transport_vm(self.image, ident, prio=2, s0_16=0, odd_vd=0)
            vm2.run(0x00AF3424, 40, 0, 0, 0)
            _drain_uart_events(vm2, st2)
            self.assertEqual(len(st2['tx']), 1)
            self.assertEqual(st2['tx'][0][5:11], bytes([0x34, 0x28, 0x00, 0x00, 0x06, m434.CMD34_BUDGET_MS]))

            # (c) type=1 stop/hold -> flags = 0x03
            vm1, st1 = _setup_m434_transport_vm(self.image, ident, prio=2, s0_16=0, odd_vd=0)
            vm1.run(0x00AF34A6, 6907, 0, 0, 0)
            _drain_uart_events(vm1, st1)
            self.assertEqual(len(st1['tx']), 1)
            self.assertEqual(st1['tx'][0][5:11], bytes([0x34, 0xFB, 0x1A, 0x00, 0x03, m434.CMD34_BUDGET_MS]))

        # (d) Real Type 2 Timeout (0x00452618) with cb=NULL executes cleanly with zero crash
        vmt, stt = _setup_m434_transport_vm(self.image, t.SIG, prio=2, s0_16=0, odd_vd=0)
        vmt.run(0x00AF3326, 6907, 0, 0, 0)
        _drain_uart_events(vmt, stt)
        self.assertEqual(t.word(vmt, m434.S0_ADDR + 0x24), 2)
        self.assertEqual(t.word(vmt, m434.S0_ADDR + 0x40), 0)
        vmt.run(0x00452618, count=5000)
        self.assertEqual(stt['b190c8'], [])

    def test_m434_10vd_alternating_even_odd_full_producer_consumer_loop(self):
        """Full 10-VD closed loop: 0x00A924C6 -> Q478 -> 0x00AF65D6 -> M434_TX -> UART TX/RX + odd-VD cmd 0x35."""
        seq = [
            (3, 6800), (3, 6840), (3, 6880), (3, 6920),  # VDs 0..3 pull-back
            (3, 6960), (3, 7000), (3, 7040), (3, 7080),  # VDs 4..7 pull-back
            (0, 7080), (0, 7080),                        # VDs 8..9 stationary HOLD
        ]
        for ident in (t.SIG, t.SAM):
            for prio in (2, 1, 0):
                now_us = 5000000
                vm, st = _setup_m434_transport_vm(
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

                sent_34_positions = []
                sent_35_count = 0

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

                    # Producer 0x00A924C6 -> writes Q478
                    st['clock'] = t_us + 100
                    vm.run(0x00A924C6, sl, count=100000)

                    # Window 0 consumer 0x00AF65D6(r0=1, r1=1)
                    tx_before = len(st['tx'])
                    st['clock'] = t_us + 200
                    vm.run(0x00AF65D6, 1, 1, count=100000)
                    _drain_uart_events(vm, st)

                    # Window 2 consumer 0x00AF65D6(r0=1, r1=0) while cmd 0x34 is still in-flight on even VDs -> must skip!
                    st['clock'] = t_us + 4200
                    vm.run(0x00AF65D6, 1, 0, count=100000)
                    _drain_uart_events(vm, st)

                    if len(st['tx']) > tx_before:
                        self.assertEqual(len(st['tx']) - tx_before, 1, 'W2 must skip while W0 cmd 0x34 is in-flight')
                        frm = st['tx'][-1]
                        self.assertEqual(frm[5], 0x34)
                        sent_34_positions.append(struct.unpack_from('<H', frm, 6)[0])
                        # Lens completes cmd 0x34 ACK at t + 6 ms
                        _sim_type2_rx(vm, bytes([0x34, 0x00, frm[6], frm[7]]) + bytes(20))

                    # Window 3 on odd VDs: cmd 0x35 position feedback must see 100% idle UART!
                    if odd == 1:
                        self.assertEqual(t.word(vm, m434.S0_ADDR + 0x24), 0, f'VD {vd}: UART not idle for cmd 0x35!')
                        self.assertEqual(vm.run(m434.TYPE2_ENQUEUE_FN, p35, 0x00B21ED1), 0)
                        _drain_uart_events(vm, st)
                        self.assertEqual(st['tx'][-1][5:7], bytes([0x35, 0x00]))
                        sent_35_count += 1
                        _sim_type2_rx(vm, bytes([0x35]) + bytes(39))

                # Teardown M=4 -> 7
                vm.word(m41d.MODE_ADDR, 7)
                vm.run(0x00AF6588, 0, count=100000)
                vm.run(0x00AF0EE8, count=100000)

                self.assertEqual(st['forbidden'], [])
                self.assertEqual(st['b190c8'], [])
                self.assertEqual(st['errors'], [])
                self.assertEqual(sent_35_count, 5, 'Odd-VD cmd 0x35 must run on all 5/5 odd VDs')
                self.assertEqual(vm.read(0x013B5128 + 3, 1)[0], 0, 'Type 1 ring 0x013B5128 must stay empty (0 stale packets)')
                self.assertEqual(st['unsub'], [(0x00A9241D, 0)])

                if prio in (1, 2):
                    # Even VDs 0, 2, 4, 6 each emit exact fresh absolute cmd 0x34; HOLD VDs 8..9 emit 0
                    self.assertEqual(sent_34_positions, [6800, 6880, 6960, 7040])
                    self.assertEqual(st['cb_a93858'], 20)
                else:
                    # AF(0) priority: zero M4-34 activity
                    self.assertEqual(sent_34_positions, [])
                    self.assertEqual(st['cb_a93858'], 0)


if __name__ == '__main__':
    unittest.main()
