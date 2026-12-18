"""Route 2 offline acceptance tests. No sampling, networking or device imports."""
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as a

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import audit_boot_page_tables as boot
import build_lens_afc_route2 as r
import lens_route2_replay as t

RATES = ((3, 120, 8), (3, 60, 16), (0, 30, 33), (0, 20, 50),
         (1, 15, 66), (1, 10, 100), (2, 5, 200))
STATUS = 0x1AAF30C
PTR = 0x1AAF528
CLASS = 0x1BD1328
R = [a.UC_ARM_REG_R0+k for k in range(13)] + [a.UC_ARM_REG_SP, a.UC_ARM_REG_LR,
                                              a.UC_ARM_REG_PC, a.UC_ARM_REG_CPSR]


def snapshot(vm):
    return tuple(vm.u.reg_read(k) for k in R)


def configure(vm, ident, present=1, category=4, status=5, flag=None, ptr=t.LIF):
    vm.u.mem_write(t.LIF+43, struct.pack('<H', ident))
    vm.word(0x13B7760, present)
    vm.word(STATUS, status)
    vm.word(STATUS+16, category)
    vm.run(0xB2FDD4, ident)
    if flag is not None:
        vm.byte(CLASS, flag)
    vm.word(PTR, ptr)


def probe_site(vm, site, q8=2133, ms=8, flags=0xA80A0000, *, lr=None,
               slot=t.SEQ, vt=r.VT, spacing=24, ticks=None, arg_delta=0x7E4):
    """Stop precisely at original continuation. Include all GPRs, LR and CPSR."""
    for i in range(13):
        vm.u.reg_write(R[i], 0x12345000+i)
    sp, fp = t.STACK, t.STACK+16
    vm.word(t.SEQ, vt)
    vm.word(fp+4, lr if lr is not None else (0xA90233 if site == 0xAA4058 else 0xA90271))
    vm.word(fp-8, t.P+32)
    vm.word(fp+24, fp+arg_delta)
    vm.word(fp+0x7E4+16, ms)
    vm.word(t.P+0xA4C, q8)
    t.regs(vm, r4=(q8*2000 & 0xFFFFFFFF) >> 8 if ticks is None else ticks,
           r5=slot+4+spacing, r6=slot+4, r7=fp, lr=0x100001, sp=sp)
    if site == 0xA27BC2:
        vm.word(sp, 0xF00D)
        vm.word(sp+4, 0x100001)
    vm.u.reg_write(a.UC_ARM_REG_CPSR, (vm.u.reg_read(a.UC_ARM_REG_CPSR) & ~0xF80F0000) | flags)
    stop = {0xA27BC2: 0xB2F898, 0xB2FCBE: 0xB2FCC2, 0xAA4058: 0xAA4060, 0xA8E2BA: 0xA8E2C2}[site]
    vm.trace.clear()
    vm.writes.clear()
    vm.u.emu_start(site | 1, stop, count=256)
    assert vm.u.reg_read(a.UC_ARM_REG_PC) == stop
    return snapshot(vm), list(vm.writes)


class Route2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = r.BASE_FILE.read_bytes()
        cls.image, cls.sections, cls.spans = r.assemble(cls.base)

    def test_artifacts_guards_and_reversible_sectors(self):
        with self.assertRaises(ValueError):
            r.build(r.DEFAULT)
        with self.assertRaises(ValueError):
            r.build(ROOT/'invalid', acknowledge_experimental=True)
        with self.assertRaises(ValueError):
            r.assemble(self.base[:-1]+b'X')
        self.assertEqual(r.sha(self.image), r.OVERLAY_SHA)
        self.assertEqual(r.normalized(self.base)[:32], r.PAIR_ID)
        self.assertNotEqual(r.normalized(self.image)[:32], r.PAIR_ID)
        self.assertEqual(self.image[r.ID_POS:r.ID_POS+16], bytes.fromhex(r.PAIR_ID))
        # Whole-image inverse: the only changed bytes must be the four redirects
        # and empty RX slots. Covers all code and data, including all filters.
        restored = bytearray(self.image)
        for lo, hi, name in self.spans:
            if lo >= 0x128000:
                self.assertEqual(hi-lo, 4)
                self.assertIn(lo, {0xA27BC2, 0xB2FCBE, 0xAA4058, 0xA8E2BA})
            else:
                self.assertTrue(0x119000 <= lo < hi <= 0x11A000)
                self.assertEqual(r.at(self.base, lo, hi-lo), bytes(hi-lo))
            restored[lo-r.BASE:hi-r.BASE] = r.at(self.base, lo, hi-lo)
        self.assertEqual(restored, self.base)
        for lo, hi in ((0x4509E8, 0x450A90), (0x45572C, 0x457A00), (0xAF30D2, 0xAF3154),
                       (0xAF65D6, 0xAF6A3E), (0xB289F0, 0xB28E00), (0xB2FDD4, 0xB30480),
                       (0xB18C32, 0xB1A474), (0x108000, 0x119000), (0x1151000, 0x1152000)):
            self.assertEqual(r.at(self.image, lo, hi-lo), r.at(self.base, lo, hi-lo))
        r.OUT_ROOT.mkdir(parents=True, exist_ok=True)
        from uuid import uuid4
        import shutil
        out = r.OUT_ROOT / ('verify-'+uuid4().hex)
        meta = r.build(out, acknowledge_experimental=True)
        self.addCleanup(shutil.rmtree, out)
        with self.assertRaises(FileExistsError):
            r.build(out, acknowledge_experimental=True)
        self.assertFalse(meta['hardware_ready'])
        raw = bytearray((out/'cpapp-b.ospi-bswap16.bin').read_bytes())
        self.assertEqual(raw[::2], self.image[1::2])
        self.assertEqual(raw[1::2], self.image[::2])
        for item in meta['sectors_vs_90632c7']:
            sector = int(item['ospi'], 0)
            pos = sector - 0x200000
            self.assertEqual(r.sha(raw[pos:pos+4096]), item['after'])
            raw[pos:pos+4096] = (out/f'rollback-90632c7/nor_{sector:08x}.bin').read_bytes()
            self.assertEqual(r.sha(raw[pos:pos+4096]), item['before'])
        self.assertEqual(r.swap16(raw), self.base)

    def test_solid_all_descriptors_both_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder/'cp').mkdir()
            (folder/'cp/cpapp-b.bin').write_bytes(self.image)
            (folder/'build-manifest.json').write_text(json.dumps({'cpapp': {'sha256_out': r.sha(self.image)}}))
            boot.run(folder)  # includes the stock and deliberate broken-retention controls
        for mode in (0, 1):
            before = boot.build(self.base, mode, True)
            after = boot.build(self.image, mode, True)
            self.assertEqual(before[:5], after[:5])
            for page in (*boot.RX, *boot.RW):
                self.assertEqual(before[6](page), after[6](page))
            self.assertEqual(after[6](r.PAGE), 0xD021163E if mode else 0x11963E)

    def test_all_65536_ids_even_if_classifier_stale(self):
        # No Python instruction hooks in this exhaustive run. Deliberately give
        # every Sony/reserved model a stale classifier=1, the stronger negative.
        cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        cpu.mem_map(0x100000, 0x2200000)
        cpu.mem_write(r.PAGE, r.at(self.image, r.PAGE, 4096))
        for va, data in t.capture(t.SIG).items():
            if 0x1374000 <= va < 0x2200000:
                cpu.mem_write(va, data)
        cpu.reg_write(a.UC_ARM_REG_LR, 0x100001)
        for ident in range(65536):
            cpu.mem_write(t.LIF+43, struct.pack('<H', ident))
            cpu.emu_start(r.PAGE | 1, 0x100000, count=100)
            self.assertEqual(cpu.reg_read(a.UC_ARM_REG_PC), 0x100000)
            self.assertEqual(cpu.reg_read(a.UC_ARM_REG_R0), int(ident >= 0xC000 and ident % 4096 != 4095))

    def test_three_lenses_command_and_protocol_invariants(self):
        for ident, count in ((t.GM, 75), (t.SAM, 34), (t.SIG, 35)):
            for image in (self.base, self.image):
                with self.subTest(lens=hex(ident), overlay=image is self.image):
                    vm = t.setup(image, ident)
                    lif = vm.read(t.LIF, 512)
                    credit = vm.read(0x1BD0FF4, 40)
                    vm.run(0xB2FDD4, ident)
                    vm.u.mem_write(t.BL, bytes([0xA5])*108)
                    vm.run(0xB271FE, count=30000)
                    table = vm.read(t.BL, 108)
                    self.assertEqual(table, t.capture(ident)[t.BL])
                    self.assertEqual(sum(table), count)
                    if ident != t.GM:
                        self.assertEqual(lif[9:33], bytes(24))
                        self.assertTrue(all(not table[i] for i in (0x43, 0x4A, 0x6B)))
                        self.assertEqual(vm.run(0xAF30D2), 1)
                        self.assertEqual(vm.run(0xAF65D6, t.ARG, 1), 0)
                        self.assertIn(0xAF68A2, vm.trace)
                        self.assertFalse(set(vm.trace) & {0x435FA4, 0x435E90, 0x436C40, 0x436C70, 0x436CB8})
                    else:
                        self.assertEqual(vm.run(0xAF30D2), 0)
                    self.assertEqual(vm.read(t.LIF, 512), lif)
                    self.assertEqual(vm.read(0x1BD0FF4, 40), credit)
                    self.assertEqual(vm.read(t.BL, 108), table)
                    self.assertEqual(vm.run(0xB2FC7C), int(image is self.image or ident != t.SAM))
                    self.assertEqual(vm.run(0xA27BA4, t.CTX), int(image is self.base and ident != t.GM))

    def chain(self, vm, selector, fps):
        t.rate(vm, selector, fps)
        gates = t.gates(vm)
        sync = t.sync_window(vm)
        cached = t.publish(vm)
        async_ms = t.async_interval(vm)
        events, nominal, first, block = t.post(vm)
        self.assertEqual(events, [])
        self.assertEqual((sync[0], async_ms, nominal), (nominal,)*3)
        self.assertEqual(sync[4], first)
        self.assertEqual(cached, (sync[5], sync[3], sync[1], sync[2], sync[4]))
        return gates, sync, cached, block

    def test_measured_three_lens_sync_async_and_bof(self):
        for ident in (t.GM, t.SIG, t.SAM):
            for selector, fps, ms in RATES:
                with self.subTest(lens=hex(ident), fps=fps):
                    base = self.chain(t.setup(self.base, ident), selector, fps)
                    vm = t.setup(self.image, ident)
                    out = self.chain(vm, selector, fps)
                    if ident == t.GM:
                        self.assertEqual(out, base)
                    elif fps <= 30:
                        self.assertEqual(base[1:], out[1:])
                    self.assertEqual(out[0], (0, 0))
                    self.assertEqual(out[1][0], ms)
                    self.assertEqual(out[1][4], 0x412B55 if ident == t.GM and fps == 120 else 0)
                    self.assertEqual(base[1][0], max(ms, 33) if ident != t.GM else ms)
                    if ident != t.GM:
                        _, trace = t.bof(vm, 2133 if fps == 120 else 4266)
                        for pc in (0x4DFB48, 0x4FD458, 0x4DD93C):
                            self.assertEqual(pc in trace, fps >= 60)
                        self.assertEqual(vm.read(t.BL, 108), t.capture(ident)[t.BL])

    def test_post_detects_each_unmatch_but_not_interval_alone(self):
        for ident in t.CAPTURES:
            vm = t.setup(self.image, ident)
            self.chain(vm, 3, 120)
            for off, name, pc in ((8, 'lastFD', 0x4FB5B2), (4, 'expOffset', 0x4FB70A), (16, 'firstFD', 0x4FB758)):
                value = t.word(vm, t.CACHE+off)
                vm.word(t.CACHE+off, value+1)
                self.assertEqual(t.post(vm)[0], [(name, value+1, value, pc)])
                vm.word(t.CACHE+off, value)
            if ident != t.GM:
                vm.word(t.P+0x9F4, 33)
                self.assertEqual(t.post(vm)[:3], ([], 33, 0))

    def test_boost_cache_and_flash_are_still_conditional(self):
        for ident in t.CAPTURES:
            vm = t.setup(self.image, ident)
            t.gates(vm)
            self.assertTrue(t.boost(vm, 0, 66)[0])
            self.assertEqual(t.boost(vm, 1, 66)[1:], (False, 66, 66))
            self.assertEqual(t.boost(vm, 1, 8)[1:], (True, 8, 8))
            vm = t.setup(self.image, ident)
            t.gates(vm)
            vm.byte(t.SYNC+0x3064, 1)
            vm.byte(t.P+0x9E4, 1)
            self.assertEqual((t.sync_window(vm)[0], t.async_interval(vm)), (33, 33))
            vm.byte(t.P+0xC02, 0)
            vm.word(t.CHILD+0x55C0, 66)
            t.publish(vm)
            self.assertEqual(t.word(vm, t.P+0x9F4), 66)

    def test_protected_models_real_functions_and_deadlines(self):
        for model, kwargs in [(0x8011, {}), (0x8051, {}), (0x807D, {'flag': 1}),
                              (0xC583, {'category': 5}), (0xC932, {'present': 0}),
                              (0xCFFF, {}), (0xDFFF, {}), (0xEFFF, {}), (0xFFFF, {})]:
            def run(image):
                vm = t.setup(image, t.SAM)  # fallback curve, no 43/4A/6B
                configure(vm, model, **kwargs)
                vm.run(0xB271FE, count=30000)
                self.assertFalse(any(vm.read(t.BL+i, 1)[0] for i in (0x43, 0x4A, 0x6B)))
                state = []
                for entry, args in [(0xB2FC7C, ()), (0xA27BA4, (t.CTX,))]:
                    vm.run(entry, *args)
                    state.append((snapshot(vm), list(vm.writes)))
                state.append(self.chain(vm, 3, 120))
                state.append(t.boost(vm, 0, 33))
                for q8, ms in ((2133, 8), (4266, 16), (8532, 33)):
                    other = t.setup(image, t.SAM)
                    configure(other, model, **kwargs)
                    state.append(t.deadline(other, q8, ms)[:4])
                return state
            with self.subTest(model=hex(model), options=kwargs):
                self.assertEqual(run(self.image), run(self.base))

    def test_redirect_abi_flags_and_rejected_pointers(self):
        orig, new = (t.setup(img) for img in (self.base, self.image))
        for ident, opts in [(0x807D, {}), (0x8051, {'flag': 1}), (0x8011, {}),
                            (0xC123, {'present': 0}), (0xC123, {'category': 5}),
                            (0xC123, {'status': 0}), (0xC123, {'flag': 0}),
                            (0xCFFF, {'flag': 1}), (0xFFFF, {'flag': 1}),
                            *((0xC123, {'ptr': k}) for k in (0, 1, t.LIF+1, 0xFFFFFFFF, 0xF48300E0))]:
            for vm in (orig, new):
                configure(vm, ident, **opts)
            for site, *_ in r.SITES:
                for flags in (0, 0xF80F0000, 0x68050000):
                    with self.subTest(model=hex(ident), opts=opts, site=hex(site), flags=flags):
                        self.assertEqual(probe_site(new, site, flags=flags), probe_site(orig, site, flags=flags))
        configure(new, 0xD021)
        for opts in ({'lr': 0x12345}, {'slot': 0xFFFFFFFF-8}, {'spacing': 28}, {'vt': 0x1086C38},
                     {'ticks': 16665}, {'arg_delta': 0}, {'q8': 0x10000855}):
            for site in (0xAA4058, 0xA8E2BA):
                self.assertEqual(probe_site(new, site, **opts), probe_site(orig, site, **opts))

    def test_positive_abi_and_invalid_cache_controls(self):
        orig, new = (t.setup(img, t.SAM) for img in (self.base, self.image))
        for site, reg, result in ((0xAA4058, 0, 16664), (0xA8E2BA, 1, 16664), (0xB2FCBE, 0, 1)):
            for flags in (0, 0xF80F0000, 0x58050000):
                wanted = list(probe_site(orig, site, flags=flags)[0])
                wanted[reg] = result
                self.assertEqual(probe_site(new, site, flags=flags), (tuple(wanted), []))
        for address, invalid in ((t.LIF, 0), (t.LIF+33, 0), (t.LIF+34, 2),
                                 (0x14BA657, 1), (0x14BA658, 1), (CLASS, 2)):
            old = new.read(address, 1)
            new.byte(address, invalid)
            for site, *_ in r.SITES:
                self.assertEqual(probe_site(orig, site), probe_site(new, site))
            new.u.mem_write(address, old)
        for vm in (orig, new):
            configure(vm, 0, present=0, ptr=0)
        for entry, args in ((0xB2FC7C, ()), (0xA27BA4, (t.CTX,))):
            self.assertEqual(orig.run(entry, *args), new.run(entry, *args))
            self.assertEqual(snapshot(orig), snapshot(new))
        # With inconsistent live state the *unmodified* B2FC7C reads lif+51
        # before the redirect. Check exception parity; never hide this fault.
        for vm in (orig, new):
            configure(vm, t.SAM, ptr=0)
            with self.assertRaises(uc.UcError) as fault:
                vm.run(0xB2FC7C)
            self.assertEqual(fault.exception.errno, uc.UC_ERR_READ_UNMAPPED)
            self.assertEqual(vm.trace[-1], 0xB2FCB0)

    def test_legacy_1d_packet_preserved_at_af12ca(self):
        # Independent legacy entry, not a claim that AF65D6 always invokes it.
        for ident in (t.SAM, t.SIG):
            packets = []
            for img in (self.base, self.image):
                vm = t.setup(img, ident)
                vm.run(0xB271FE, count=30000)
                vm.byte(0x1AAFBE0, 0)

                def capture_packet(peer):
                    packets.append(peer.read(peer.u.reg_read(a.UC_ARM_REG_R0), 5))
                    peer.ret()

                vm.boundaries = {0xB0B218: t.returns(0), 0xAF12CA: capture_packet}
                vm.run(0xAF3326, 0x1234, 0, 0, 0)
                self.assertIn(0x435E0C, vm.trace)
                self.assertNotIn(0x435E90, vm.trace)
                self.assertEqual(vm.read(t.BL+0x1D, 1), b'\x01')
            self.assertEqual(packets, [bytes.fromhex('1d34120000')]*2)

    def test_declared_move_and_focuswait_without_advanced_commands(self):
        for ident in (t.SIG, t.SAM):
            for image in (self.base, self.image):
                vm = t.setup(image, ident)
                t.gates(vm)
                vm.run(0xB271FE, count=30000)
                sends = []

                def send(peer):
                    opcode = peer.read(peer.u.reg_read(a.UC_ARM_REG_R0), 1)[0]
                    self.assertLess(opcode, 108)
                    self.assertEqual(peer.read(t.BL+opcode, 1), b'\x01')
                    self.assertNotIn(opcode, (0x43, 0x4A, 0x6B))
                    sends.append(opcode)
                    peer.ret()

                request = 0x1AA05F8+40
                vm.u.mem_write(0x1AA05F8, bytes(128))
                vm.byte(request+4, 1)
                vm.word(request+8, 123)
                vm.byte(request+12, 1)
                vm.word(request+40, 0xB2FC71)
                vm.u.mem_write(t.LENS_WAIT, bytes(256))
                vm.word(t.LENS_WAIT, 0x13B7598)
                vm.word(t.LENS_WAIT+8, 2)
                vm.word(t.LENS_WAIT+16, 1)
                vm.word(t.LENS_WAIT+60, 200000)
                vm.byte(t.LENS_WAIT+20, 1)
                vm.byte(t.LENS_WAIT+21, 1)
                vm.byte(0x1393B20+0x2772, 0)
                vm.boundaries = {pc: t.returns(0) for pc in (0xB0B262, 0xBDF3E2, 0x63C76C, 0x63C278, 0xB2FC70)}
                vm.boundaries.update({0x803750: t.returns(t.NOW), 0x451E58: send, 0x45242C: send})
                vm.run(0xB19B74, 0x13B7598, t.LENS_WAIT)
                self.assertEqual(sends, [0x34])
                self.assertEqual(t.word(vm, t.LENS_WAIT), 0x13B759C)
                self.assertIn(0xAF70E4, vm.trace)

    def test_valid_deadline_bands_and_near_misses(self):
        vm = t.setup(self.image)
        configure(vm, 0xC123)  # generic non-sample ID
        for site, index, original in ((0xAA4058, 0, 133334), (0xA8E2BA, 1, 100000)):
            for ms, lo, hi in [(8, 2048, 2176), (16, 4096, 4352), (33, 8448, 8704), (50, 12672, 12928)]:
                for q8 in (lo-1, lo, hi, hi+1):
                    regs, writes = probe_site(vm, site, q8, ms)
                    expected = min(original, q8*2000 >> 8) if lo <= q8 <= hi else original
                    self.assertEqual((regs[index], writes), (expected, []))
                    self.assertEqual(regs[-1] & 0xF80F0000, 0xA80A0000)
            for ms in (0, 1, 9, 15, 32, 51, 66, 100, 200, 0xFFFFFFFF):
                self.assertEqual(probe_site(vm, site, ms=ms)[0][index], original)
            for q8 in (0, 1, 2000, 3201, 5120, 10000, 17066, 51200, 0xFFFFFFFF):
                self.assertEqual(probe_site(vm, site, q8=q8)[0][index], original)

    def test_full_deadline_caller_and_elapsed(self):
        for ident in t.CAPTURES:
            for ms, q8 in ((8, 2133), (8, 2143), (16, 4266), (33, 8532), (50, 12800), (66, 16896), (200, 51200)):
                with self.subTest(model=hex(ident), ms=ms, period=q8):
                    old = t.deadline(t.setup(self.base, ident), q8, ms)
                    new = t.deadline(t.setup(self.image, ident), q8, ms)
                    if ident == t.GM or ms >= 66:
                        self.assertEqual(old[:4], new[:4])
                    else:
                        ticks = q8*2000 >> 8
                        self.assertEqual(new[:3], (ticks, ticks, 0))
                        self.assertIn(0x119300, new[4])
                        self.assertIn(0x119500, new[4])
            if ident != t.GM:
                for ms, multiple in ((8, 1), (16, 2), (33, 4), (50, 6)):
                    result = t.deadline(t.setup(self.image, ident), 2133, ms)
                    self.assertEqual(result[0], multiple*16664)
                for elapsed in (16664, 133312):
                    result = t.deadline(t.setup(self.image, ident), 2133, 8, elapsed)
                    self.assertEqual(result[:2], (elapsed, 0))
                for requested in (66, 200):
                    self.assertEqual(t.deadline(t.setup(self.base, ident), 2133, requested)[:4],
                                     t.deadline(t.setup(self.image, ident), 2133, requested)[:4])

    def test_joined_cadence_judge_and_deadline(self):
        # Carry the actual computed interval to the BOF producer. No frame
        # shortening fixture: retain A28/A48 and any prior sequence delay.
        points = ((3, 120, 2133, 16664), (3, 60, 4266, 33328),
                  (0, 30, 8532, 65656), (0, 20, 12800, 99000),
                  (1, 15, 16896, 131000), (2, 5, 51200, 399000))
        for ident in t.CAPTURES:
            for selector, fps, q8, delta in points:
                outcomes = []
                for img in (self.base, self.image):
                    vm = t.setup(img, ident)
                    vm.run(0xB271FE, count=30000)
                    _, sync, _, _ = self.chain(vm, selector, fps)
                    _, trace = t.bof(vm, q8, responded=True)
                    self.assertEqual(0x4DFB48 in trace, sync[0] <= 32)
                    ms = t.word(vm, t.P+0x9F4)
                    self.assertEqual(ms, sync[0])
                    deadline = t.deadline(vm, q8, ms, calculate_slow=True)
                    self.assertEqual(vm.read(t.BL, 108), t.capture(ident)[t.BL])
                    outcomes.append((ms, sync[4], *deadline[:4]))
                if ident == t.GM or fps <= 15:
                    self.assertEqual(*outcomes)
                if ident != t.GM:
                    self.assertEqual(outcomes[1][2:5], (delta, delta, 0))

    def test_slow_bof_upstream_time_not_lost(self):
        for count, delta in ((0, 65656), (8, 132312)):
            vm = t.setup(self.image)
            vm.byte(0x1B030A4, count)
            self.assertEqual(t.deadline(vm, 2133, 33, calculate_slow=True)[0], delta)
            self.assertEqual(t.word(vm, t.P+0xA28), count or 4)
            self.assertEqual(t.word(vm, t.P+0xA48), (count or 4)*2133-128)
        for ms, q8, expected in ((33, 8532, 65656), (50, 12800, 99000)):
            self.assertEqual(t.deadline(t.setup(self.image), q8, ms, calculate_slow=True)[0], expected)

    def test_focus_event_and_legacy_threshold(self):
        for ident in (t.SAM, t.SIG):
            for ready in (False, True):
                vm = t.setup(self.image, ident)
                self.chain(vm, 3, 120)
                # An event alone is insufficient with the idle snapshot's 0/0.
                state, trace = t.bof(vm, 2133, ready)
                self.assertEqual(state, 3)
                self.assertIn(0xB18D28, trace)
                vm = t.setup(self.image, ident)
                self.chain(vm, 3, 120)
                vm.word(t.LENS_WAIT+8, 2)
                vm.word(t.LENS_WAIT+12, 1)
                state, trace = t.bof(vm, 2133, ready)
                self.assertTrue({0xBB7112, 0xB18C32} <= trace)
                self.assertEqual(state, 9 if ready else 3)
                delta, remaining, wait, reason, _ = t.deadline(t.setup(self.image, ident), 2133, 8, focus=not ready)
                self.assertEqual((delta, remaining, wait, reason & 2), (16664, 16664, int(not ready), 0 if ready else 2))
            for img in (self.base, self.image):
                vm = t.setup(img, ident)
                vm.word(0x1A999F0, t.NOW)
                vm.word(0x1A999E8, 33328)
                for d in (19999, 20000, 20001, 66000):
                    vm.boundaries[0x803750] = t.returns(t.NOW+d)
                    self.assertEqual(vm.run(0xAA434A), int(d > 20000))
                    vm.word(t.STACK+16, 77)
                    vm.run(0xAAF6C8, end=0xAAF6DA)
                    self.assertEqual(t.word(vm, t.STACK+16), 77+(33328 if d > 20000 else 0))
                for state in (0, 2, 3, 7):
                    vm.word(0x1AA5184, state)
                    self.assertEqual(vm.run(0xB1A43A), int(state > 2))


if __name__ == '__main__':
    unittest.main(verbosity=2)
