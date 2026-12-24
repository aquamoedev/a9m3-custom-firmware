"""Pure host tests. No executable, serial port, USB interface or camera involved."""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import flash_cetus_nor as nor

BASE, S = nor.CPAPP_NOR_BASE, nor.SECTOR_SIZE
PILOT = ROOT / 'output/research/photo-look-components/90632c7/cp/cpapp-b.bin'
D = ROOT / 'output/lens-burst-test-packages/tier-d-custom-lut-afc120-c932-c583/cpapp-b.bin'
R2 = ROOT / 'output/lens-afc-route2/90632c7/cpapp-b.bin'
RX = 0x211000
D_ONLY = {RX, 0xB86000, 0xB9C000, 0xC27000}
ROUTE = D_ONLY | {0xB1F000}
JEDEC = (0x2C, 0x5B, 0x1A)


class MemoryNor:
    """Store the complete CP extent in physical byte order, plus scratch and tail."""
    def __init__(self):
        self.operations = []
        self.scratch = b'\xff' * S
        self.before_write = None
        self.data = None

    def load(self, logical):
        self.data = bytearray(nor.bswap16(logical) + b'\x5a' * (-len(logical) % S))
        self.operations.clear()

    def read(self, off):
        self.operations.append(('read', off))
        if off == nor.DRYRUN_OFFSET:
            return self.scratch
        if not (BASE <= off < BASE + len(self.data)) or off % S:
            raise AssertionError(f'Outside simulated CP: {off:#x}')
        return bytes(self.data[off-BASE:off-BASE+S])

    def write(self, off, data):
        if len(data) != S or off % S or off < BASE:
            raise AssertionError('unsafe simulated write')
        if self.before_write:
            self.before_write(off, data)
        self.operations.append(('write', off))
        if off == nor.DRYRUN_OFFSET:
            self.scratch = data
        else:
            if off-BASE+S > len(self.data):
                raise AssertionError('write outside simulated image')
            self.data[off-BASE:off-BASE+S] = data

    def erase(self, off):
        if off != nor.DRYRUN_OFFSET:
            raise AssertionError('unexpected erase')
        self.operations.append(('erase', off))
        self.scratch = b'\xff' * S

    def fb(self, *args, **kwargs):
        if args != ('reboot',):
            raise AssertionError(f'unexpected transport call: {args}')
        self.operations.append(('reboot', None))
        return 0, 'OKAY'

    def writes(self):
        return [off for op, off in self.operations if op == 'write' and off != nor.DRYRUN_OFFSET]


class FlashCetusNorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = nor.STOCK_CPAPP.read_bytes()
        cls.pilot = PILOT.read_bytes()
        cls.d = D.read_bytes()
        cls.route = R2.read_bytes()
        for image, digest in (
            (cls.stock, nor.STOCK_SHA256),
            (cls.pilot, 'f4951fcbbf16e179d5a8f1b5ba1865ef9ea42c597b468593adc4c8cbb045dff7'),
            (cls.d, '03a5638321437c060281fbb3802c6c4c372deeb8c2d04500fdb42ca0157ff6a8'),
            (cls.route, '8c9c0de7783ccbcfe8abd483cb88542f20dbf1667178b9d62a1dae3b7ea13d8c'),
        ):
            if len(image) != 20_872_312 or nor.sha256_bytes(image) != digest:
                raise AssertionError('wrong local test image')
        # Reproduce the original stock-vs-target algorithm independently.
        mixed = bytearray(cls.d)
        for rel in range(0, len(cls.stock), S):
            if cls.stock[rel:rel+S] != cls.pilot[rel:rel+S]:
                mixed[rel:rel+S] = cls.pilot[rel:rel+S]
        cls.mixed = bytes(mixed)
        if nor.sha256_bytes(cls.mixed) != '787cc3eae86c1b578edcddce72d273e0763225628e00ba9bdee4dfdd610cd258':
            raise AssertionError('unexpected historical mixed fixture')

    def setUp(self):
        cm = contextlib.ExitStack()
        self.addCleanup(cm.close)
        self.tmp = Path(cm.enter_context(tempfile.TemporaryDirectory()))
        self.dev = MemoryNor()
        self.enter = mock.Mock(return_value=True)
        self.jedec = mock.Mock(return_value=JEDEC)
        cm.enter_context(mock.patch.object(nor.subprocess, 'run', side_effect=AssertionError('hardware I/O')))
        cm.enter_context(mock.patch.multiple(nor, enter_nor_fastboot=self.enter,
            check_cetus_and_jedec=self.jedec, read_nor_sector=self.dev.read,
            write_and_verify_nor_sector=self.dev.write, erase_nor_sector=self.dev.erase,
            fb=self.dev.fb, BACKUP_DIR=self.tmp/'legacy', SESSION_ROOT=self.tmp/'sessions',
            LEDGER_PATH=self.tmp/'state'/'touched-sectors.json'))

    def cli(self, *args, rc=0):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(nor.main([str(a) for a in args]), rc)
        return out.getvalue()

    def no_device(self):
        self.enter.assert_not_called()
        self.jedec.assert_not_called()
        self.assertEqual(self.dev.operations, [])

    def sessions(self):
        return [p.parent for p in nor.SESSION_ROOT.glob('*/session-manifest.json')]

    def assert_image(self, image):
        self.assertTrue(self.dev.data[:len(image)] == nor.bswap16(image))
        self.assertTrue(self.dev.data[len(image):] == b'\x5a' * (-len(image) % S))

    def test_import_compatibility_and_probe_cli(self):
        import probe_cetus_nor_cpapp as probe
        import verify_nor_matches_cpapp as legacy
        self.assertIs(probe.nor, nor)
        self.assertIs(legacy.nor, nor)
        for symbol in ('STOCK_CPAPP', 'CUSTOM_CPAPP', 'BACKUP_DIR', 'CPAPP_NOR_BASE',
                       'SECTOR_SIZE', 'bswap16', 'sha256_bytes', 'fb', 'enter_nor_fastboot',
                       'check_cetus_and_jedec', 'read_nor_sector', 'write_and_verify_nor_sector',
                       'run_dry_run_self_test', 'compute_dirty_sectors'):
            self.assertTrue(hasattr(nor, symbol))
        self.dev.load(self.mixed)
        out = io.StringIO()
        with mock.patch.object(sys, 'argv', ['probe', '--no-defaults', '--candidate', f'pilot={PILOT}',
                '--candidate', f'tierD={D}', '--candidate', f'route2={R2}']), contextlib.redirect_stdout(out):
            self.assertEqual(probe.main(), 0)
        for count in (21, 11, 20):
            self.assertIn(f'{count}/25 sectors match', out.getvalue())
        with mock.patch.object(sys, 'argv', ['verify', '--custom', str(PILOT), '--extra', '0x211000']), contextlib.redirect_stdout(out):
            self.assertEqual(legacy.main(), 1)
        self.assertEqual(self.dev.writes(), [])

    def test_plan_is_pure_and_union_is_exact(self):
        info = json.loads(self.cli('plan', '--custom', PILOT, '--previous', D, '--previous', R2,
                                   '--extra-sector', '211000', '--extra-sector', '0x212000', '--json'))
        self.no_device()
        self.assertEqual(list(self.tmp.iterdir()), [])
        self.assertEqual(info['sector_count'], 26)
        self.assertEqual(info['target_sha256'], nor.sha256_bytes(self.pilot))
        self.assertEqual(info['write_order'][-2:], [RX, 0x212000])
        self.assertEqual(info['write_order'], sorted(info['union_nor_offsets'],
                                                    key=lambda off: (off < BASE+0x20000, off)))
        self.assertEqual(len(set(info['union_nor_offsets'])), 26)
        row = next(r for r in info['sectors'] if r['nor_offset'] == RX)
        self.assertEqual(row['previous_diff_bytes'], [286, 877])
        self.assertEqual(row['stock_diff_bytes'], 0)
        self.assertEqual(nor.order_sectors_for_write([0x21000, 0, 0x20000, 0x1F000], True),
                         [0x20000, 0x21000, 0, 0x1F000])
        self.assertEqual(nor.compute_union_dirty_sectors(bytes(S*3), bytes(S*3), (),
                         [BASE+S], [BASE+S, BASE]), [0, S])

    def test_historical_four_sectors_and_verify_diagnostics(self):
        self.dev.load(self.d)
        self.assertEqual({BASE+r for r in nor.compute_dirty_sectors(self.mixed, self.pilot)}, D_ONLY)
        out = self.cli('verify', '--custom', PILOT, '--previous', D, rc=1)
        self.assertIn('previous[0]', out)
        self.assertIn('18/24', out)
        self.assertEqual(self.dev.writes(), [])
        self.cli('flash', '--custom', PILOT, '--previous', D, '--skip-dry-run')
        self.assertTrue(D_ONLY <= set(self.dev.writes()))
        self.assertEqual(self.dev.writes()[-1], RX)
        self.assert_image(self.pilot)
        self.assertIn('0/24', self.cli('verify', '--custom', PILOT, '--previous', D))
        self.assertTrue(D_ONLY <= nor._read_ledger(nor.LEDGER_PATH))

    def test_mixed_to_route_then_exact_rollback(self):
        self.dev.load(self.mixed)
        initial = bytes(self.dev.data)
        nor.BACKUP_DIR.mkdir()
        old = nor.BACKUP_DIR/'nor_00211000.bin'
        old.write_bytes(b'legacy never overwritten')
        def pre_write(off, data):
            session, = self.sessions()
            manifest, backup = nor._load_backup(session)
            self.assertEqual(len(backup), 25)
            self.assertEqual(manifest['state'], 'applying')
            for k, v in backup.items():
                self.assertEqual(v, initial[k-BASE:k-BASE+S])
            if off != nor.DRYRUN_OFFSET:
                self.assertIn(off, nor._read_ledger(nor.LEDGER_PATH))
        self.dev.before_write = pre_write
        self.cli('flash', '--custom', R2, '--previous', D, '--previous', PILOT, '--tag', 'route2', '--reboot')
        self.assert_image(self.route)
        self.assertEqual(self.dev.writes(), sorted(ROUTE))
        self.assertIn(('erase', nor.DRYRUN_OFFSET), self.dev.operations)
        self.assertEqual(self.dev.scratch, b'\xff'*S)
        self.assertEqual(self.dev.operations[-1], ('reboot', None))
        self.assertEqual(nor._read_ledger(nor.LEDGER_PATH), ROUTE)
        session, = self.sessions()
        self.assertRegex(session.name, r'^\d{8}T\d{6}Z-route2-')
        manifest, saved = nor._load_backup(session)
        self.assertEqual((manifest['written'], manifest['skipped'], manifest['state']), (5, 20, 'verified'))
        self.assertEqual(manifest['jedec_id'], '2c5b1a')
        self.assertEqual(manifest['target_sha256'], nor.sha256_bytes(self.route))
        self.assertEqual(manifest['stock_sha256'], nor.STOCK_SHA256)
        self.assertEqual([p['sha256'] for p in manifest['previous']], [nor.sha256_bytes(i) for i in (self.d, self.pilot)])
        for row in manifest['sectors']:
            off = row['nor_offset']
            self.assertEqual(row['status'], 'written' if off in ROUTE else 'skipped')
            self.assertEqual(row['after_sha256'], nor.sha256_bytes(self.dev.data[off-BASE:off-BASE+S]))
        self.assertEqual(self.dev.operations[-26:-1], [('read', off) for off in sorted(saved)])
        self.assertEqual(old.read_bytes(), b'legacy never overwritten')
        self.dev.before_write = None
        self.dev.operations.clear()
        self.cli('rollback', '--backup-dir', session, '--skip-dry-run', '--reboot')
        self.assertEqual(self.dev.writes(), sorted(ROUTE-{RX})+[RX])
        self.assertTrue(self.dev.data == initial)
        self.assertEqual(self.dev.operations[-1], ('reboot', None))
        self.assertEqual({off for op, off in self.dev.operations[-26:-1] if op=='read'}, set(saved))
        self.dev.operations.clear()
        self.cli('rollback', '--backup-dir', session)
        self.assertEqual(self.dev.writes(), [])

    def test_ledger_only_downgrade_and_isolated_sessions(self):
        self.dev.load(self.pilot)
        ledger = self.tmp/'lab.json'
        with mock.patch.object(nor, '_utc', return_value='20261219T000000Z'):
            self.cli('flash', '--custom', R2, '--ledger-path', ledger, '--tag', 'trial', '--skip-dry-run')
            self.assertEqual(nor._read_ledger(ledger), ROUTE)
            self.assertFalse(nor.LEDGER_PATH.exists())
            self.dev.operations.clear()
            self.assertEqual(json.loads(self.cli('plan', '--custom', PILOT, '--no-ledger', '--json'))['sector_count'], 20)
            self.cli('flash', '--custom', PILOT, '--ledger-path', ledger, '--tag', 'trial', '--skip-dry-run')
        self.assertEqual(len(self.sessions()), 2)
        self.assertEqual(self.dev.writes(), sorted(ROUTE-{RX})+[RX])
        self.assertEqual(nor._read_ledger(ledger), ROUTE)
        self.assert_image(self.pilot)

    def test_restore_stock_includes_all_25_and_low_region_last(self):
        self.dev.load(self.route)
        self.cli('flash', '--restore-stock', '--custom', R2, '--no-ledger', '--skip-dry-run')
        self.assert_image(self.stock)
        writes = self.dev.writes()
        self.assertEqual(len(writes), 25)
        self.assertEqual(writes, sorted(writes, key=lambda x: (x < BASE+0x20000, x)))
        self.assertFalse(nor.LEDGER_PATH.exists())
        self.assertIn('0/25', self.cli('verify', '--target', 'stock', '--custom', R2))
        self.assertIn('DIFF matches=stock', self.cli('verify', '--custom', R2, rc=1))

    def test_bad_paths_ledger_images_offsets_before_hardware(self):
        for off in (0, BASE-S, BASE+1, 0x15E8000, nor.NOR_FLASH_SIZE, -S, True):
            with self.assertRaises(ValueError):
                nor.compute_union_dirty_sectors(self.stock, self.pilot, ledger_nor_offsets=[off])
        for cmd in ('flash', 'plan', 'verify'):
            for off in ('0x001ff000', '0x00200001', '0x015e8000'):
                with self.assertRaises(ValueError):
                    self.cli(cmd, '--custom', R2, '--extra-sector', off)
        bad = self.tmp/'wrong.bin'
        bad.write_bytes(b'wrong size')
        for args in [('--custom', bad), ('--custom', R2, '--previous', bad), ('--custom', R2, '--tag', '../escape')]:
            with self.assertRaises(ValueError):
                self.cli('flash', *args)
        bad.write_bytes(nor.bswap16(self.route))
        with self.assertRaisesRegex(ValueError, 'bswap16'):
            self.cli('flash', '--custom', bad)
        with mock.patch.object(nor, 'STOCK_CPAPP', PILOT), self.assertRaises(ValueError):
            self.cli('flash', '--custom', R2)
        bad.write_text('{"touched_sectors": [0]}')
        with self.assertRaises(ValueError):
            self.cli('flash', '--custom', PILOT, '--ledger-path', bad)
        self.no_device()

    def test_rollback_corruption_range_index_and_jedec(self):
        self.dev.load(self.pilot)
        self.cli('flash', '--custom', R2, '--skip-dry-run')
        session, = self.sessions()
        path = session/'session-manifest.json'
        original = path.read_bytes()
        self.enter.reset_mock()
        self.jedec.reset_mock()
        self.dev.operations.clear()
        sector = session/'nor_00211000.bin'
        raw = sector.read_bytes()
        for corrupt in (raw[1:], bytes([raw[0]^1])+raw[1:]):
            sector.write_bytes(corrupt)
            with self.assertRaises(ValueError):
                self.cli('rollback', '--backup-dir', session)
        sector.write_bytes(raw)
        for edits in ({'nor_offset': BASE-S}, {'nor_offset': BASE+1}, {'nor_offset': 0x15E8000},
                      {'file': '../nor_00200000.bin'}, {'nor_offset': BASE, 'file': 'nor_00200000.bin'}):
            obj = json.loads(original)
            obj.pop('integrity_sha256')
            obj['sectors'][1].update(edits)
            nor._save_json(path, obj)  # exercise structural checks even with a valid checksum
            with self.assertRaises(ValueError):
                self.cli('rollback', '--backup-dir', session, '--reboot')
        path.write_bytes(original.replace(b'2c5b1a', b'c2803a'))
        with self.assertRaises(ValueError):
            self.cli('rollback', '--backup-dir', session)
        self.no_device()
        path.write_bytes(original)
        self.jedec.return_value = (0xC2, 0x80, 0x3A)
        with self.assertRaises(ValueError):
            self.cli('rollback', '--backup-dir', session)
        self.assertEqual(self.dev.operations, [])

    def test_power_loss_after_erase_is_recoverable(self):
        self.dev.load(self.pilot)
        def interrupt(off, data):
            self.dev.data[off-BASE:off-BASE+S] = b'\xff'*S
            raise RuntimeError('simulated power loss')
        self.dev.before_write = interrupt
        with self.assertRaisesRegex(RuntimeError, 'power loss'):
            self.cli('flash', '--custom', R2, '--skip-dry-run', '--reboot')
        session, = self.sessions()
        manifest, before = nor._load_backup(session)
        self.assertEqual(len(before), 25)
        self.assertEqual(manifest['state'], 'applying')
        self.assertEqual(nor._read_ledger(nor.LEDGER_PATH), {RX})
        self.assertNotIn(('reboot', None), self.dev.operations)
        self.dev.before_write = None
        self.cli('rollback', '--backup-dir', session, '--skip-dry-run')
        self.assert_image(self.pilot)

    def test_post_check_catches_skipped_sector_damage_and_blocks_reboot(self):
        self.dev.load(self.pilot)
        def corrupt_earlier(off, data):
            if off == max(ROUTE):
                self.dev.data[0x20A000-BASE] ^= 0x01
        self.dev.before_write = corrupt_earlier
        with self.assertRaisesRegex(RuntimeError, '0x0020a000'):
            self.cli('flash', '--custom', R2, '--skip-dry-run', '--reboot')
        self.assertNotIn(('reboot', None), self.dev.operations)
        self.assertEqual(sum(op=='read' for op, _ in self.dev.operations[-25:]), 25)

    def test_default_ledger_includes_d_residue_without_previous(self):
        self.dev.load(self.pilot)
        self.cli('flash', '--custom', D, '--skip-dry-run')
        self.assert_image(self.d)
        self.dev.operations.clear()
        plan = json.loads(self.cli('plan', '--custom', PILOT, '--json'))
        self.assertEqual(plan['sector_count'], 24)
        self.assertTrue(D_ONLY <= set(plan['union_nor_offsets']))
        self.cli('flash', '--custom', PILOT, '--skip-dry-run')
        self.assertTrue(D_ONLY <= set(self.dev.writes()))
        self.assert_image(self.pilot)

    def test_rollback_postcheck_blocks_reboot(self):
        self.dev.load(self.mixed)
        self.cli('flash', '--custom', R2, '--previous', D, '--skip-dry-run')
        session, = self.sessions()
        self.dev.operations.clear()
        def damage_on_last(off, data):
            if off == RX:
                self.dev.data[0xB1F000-BASE] ^= 1
        self.dev.before_write = damage_on_last
        with self.assertRaisesRegex(RuntimeError, '0x00b1f000'):
            self.cli('rollback', '--backup-dir', session, '--reboot', '--skip-dry-run')
        self.assertEqual(self.dev.writes()[-1], RX)
        self.assertNotIn(('reboot', None), self.dev.operations)
        self.dev.before_write = None
        self.cli('rollback', '--backup-dir', session, '--skip-dry-run')
        self.assert_image(self.mixed)

    def test_storage_errors_prevent_target_write(self):
        self.dev.load(self.pilot)
        real_save = nor._save_json
        def fail_ledger(path, obj):
            if path == nor.LEDGER_PATH:
                raise OSError('ledger full')
            real_save(path, obj)
        with mock.patch.object(nor, '_save_json', side_effect=fail_ledger), self.assertRaises(OSError):
            self.cli('flash', '--custom', R2, '--skip-dry-run', '--reboot')
        self.assertEqual(self.dev.writes(), [])
        self.assertNotIn(('reboot', None), self.dev.operations)
        self.assert_image(self.pilot)
        self.assertEqual(len(nor._load_backup(self.sessions()[0])[1]), 25)
        with mock.patch.object(nor, '_atomic', side_effect=OSError('backup full')), self.assertRaises(OSError):
            self.cli('flash', '--custom', R2, '--reboot')
        self.assertEqual(len(self.sessions()), 1)
        self.assertNotIn(('write', nor.DRYRUN_OFFSET), self.dev.operations)
        self.assert_image(self.pilot)

    def test_tail_keeps_bytes_beyond_image_and_preflight_fails_closed(self):
        self.dev.load(self.stock)
        target = self.tmp/'tail.bin'
        target.write_bytes(self.stock[:-2]+b'\x01\x02')
        self.cli('flash', '--custom', target, '--skip-dry-run')
        self.assert_image(target.read_bytes())
        self.cli('rollback', '--backup-dir', self.sessions()[0], '--skip-dry-run')
        self.assert_image(self.stock)
        self.dev.load(self.stock)
        self.dev.data[0] ^= 1
        with self.assertRaisesRegex(RuntimeError, 'Unknown NOR base'):
            self.cli('flash', '--custom', R2, '--reboot')
        self.assertNotIn(('reboot', None), self.dev.operations)
        self.assertEqual(self.dev.writes(), [])
        self.assertNotIn(('erase', nor.DRYRUN_OFFSET), self.dev.operations)


if __name__ == '__main__':
    unittest.main(verbosity=2)
