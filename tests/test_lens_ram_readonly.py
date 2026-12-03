"""Deterministic offline RAM-reader safety and instruction regressions."""
import copy
from functools import lru_cache
from pathlib import Path
import sys
import struct
import unittest

import lens_ram_readonly as m

# No unpacked image or private capture is required by this suite.
# Sparse images contain only tracked, hash-checked scoped proof bytes.
@lru_cache(maxsize=1)
def custom_bytes():
    import json
    layout = json.loads((Path(__file__).with_name('lens_c932_snapshot.json')).read_text())['custom_elf_layout']
    raw = bytearray(stock_bytes())
    raw.extend(bytes(layout['size'] - len(raw)))
    raw[:64] = bytes.fromhex(layout['header_hex'])
    ph = struct.unpack_from('<Q', raw, 32)[0]
    for i, row in enumerate(layout['program_headers']):
        struct.pack_into('<IIQQQQQQ', raw, ph + 56*i, *row)
    return bytes(raw)


def verify_fixture(stock, custom, evidence):
    # Exercise the unchanged full verifier using the independently constructed
    # fixture's identities, NOT whole-firmware identity. All scoped hashes,
    # scoped proof hashes, getter/enum bindings and layout checks stay active.
    from unittest.mock import patch
    import hashlib
    with patch.object(m, 'STOCK_SHA', hashlib.sha256(stock_bytes()).hexdigest()), \
         patch.object(m, 'CUSTOM_SHA', hashlib.sha256(custom_bytes()).hexdigest()):
        return m.verify_images(stock, custom, evidence)


BASE = 0x7f73ad1000
# Recorded nine file-backed rows, normalized to their observed load bias.
ROWS = [
    (0, 0x4979000, 'r-xp', 0),
    (0x4979000, 0x4989000, '---p', 0x4979000),
    (0x4989000, 0x54d3000, 'r--p', 0x4979000),
    (0x54d3000, 0x5cc7000, 'rw-p', 0x54c3000),
    (0x9574000, 0x9580000, '---p', 0x9574000),
    (0x9580000, 0x95a0000, 'r-xp', 0x5cc0000),
    (0x95a0000, 0x95b0000, 'rw-p', 0x5ce0000),
    (0x95b0000, 0x95e0000, 'r-xp', 0x5cf0000),
    (0x95e0000, 0x95f0000, 'rw-p', 0x5d20000),
]


def maps_text(anonymous=True):
    rows = [(a, b, p, o, 'b3:0f', 7, '/usr/lib/appFw.so') for a, b, p, o in ROWS]
    if anonymous:
        rows.append((0x5cc7000, 0x9574000, 'rw-p', 0, '00:00', 0, ''))
    return '\n'.join(f'{BASE+a:x}-{BASE+b:x} {p} {o:08x} {dev} {ino} {name}'.rstrip()
                     for a, b, p, o, dev, ino, name in sorted(rows))


@lru_cache(maxsize=1)
def stock_bytes():
    import hashlib
    evidence = m.load_evidence()
    fixture = evidence['offline_fixture']
    layout = fixture['stock_elf_layout']
    raw = bytearray(layout['size'])
    raw[:64] = bytes.fromhex(layout['header_hex'])
    ph = struct.unpack_from('<Q', raw, 32)[0]
    for i, row in enumerate(layout['program_headers']):
        struct.pack_into('<IIQQQQQQ', raw, ph + 56*i, *row)
    assert len(fixture['proof_bytes_hex']) == len(evidence['proofs'])
    windows = list(zip(evidence['proofs'], fixture['proof_bytes_hex']))
    windows += [(p, p['hex']) for p in fixture['additional_stock_only_windows']]
    for proof, encoded in windows:
        data = bytes.fromhex(encoded)
        assert len(data) == proof['size']
        assert hashlib.sha256(data).hexdigest() == proof['sha256']
        offset = m.file_offset(raw, proof['va'], proof['size'])
        raw[offset:offset+len(data)] = data
    return bytes(raw)


NEW_FIELDS = {'setting_drive_mode_cont_shooting': {'property_id': 2129,
                                      'getter_va': 42301884,
                                      'ram_va': 129592528,
                                      'size': 4,
                                      'enums': {'0': 'DRIVE_MODE_CONT_SHOOTING_OPTION_HI_PLUS',
                                                '1': 'DRIVE_MODE_CONT_SHOOTING_OPTION_HI',
                                                '2': 'DRIVE_MODE_CONT_SHOOTING_OPTION_MID',
                                                '3': 'DRIVE_MODE_CONT_SHOOTING_OPTION_LOW'}},
 'setting_drive_mode_cont_shooting_limited': {'property_id': 2130,
                                              'getter_va': 42301924,
                                              'ram_va': 129592568,
                                              'size': 4,
                                              'enums': {'0': 'DRIVE_MODE_CONT_SHOOTING_LIMITED_OPTION_HI',
                                                        '1': 'DRIVE_MODE_CONT_SHOOTING_LIMITED_OPTION_MID',
                                                        '2': 'DRIVE_MODE_CONT_SHOOTING_LIMITED_OPTION_LOW'}},
 'setting_drive_mode_dial_hi_plus_in_electric_shutter': {'property_id': 1430,
                                                         'getter_va': 42277252,
                                                         'ram_va': 129568072,
                                                         'size': 4,
                                                         'enums': {'0': 'HI_PLUS_IN_ELECTRIC_SHUTTER_120SHOTS_SEC',
                                                                   '1': 'HI_PLUS_IN_ELECTRIC_SHUTTER_60SHOTS_SEC',
                                                                   '2': 'HI_PLUS_IN_ELECTRIC_SHUTTER_30SHOTS_SEC',
                                                                   '3': 'HI_PLUS_IN_ELECTRIC_SHUTTER_20SHOTS_SEC',
                                                                   '4': 'HI_PLUS_IN_ELECTRIC_SHUTTER_15SHOTS_SEC',
                                                                   '5': 'HI_PLUS_IN_ELECTRIC_SHUTTER_10SHOTS_SEC',
                                                                   '6': 'HI_PLUS_IN_ELECTRIC_SHUTTER_5SHOTS_SEC'}},
 'setting_drive_mode_dial_hi_in_electric_shutter': {'property_id': 1431,
                                                    'getter_va': 42277292,
                                                    'ram_va': 129568112,
                                                    'size': 4,
                                                    'enums': {'0': 'HI_IN_ELECTRIC_SHUTTER_30SHOTS_SEC',
                                                              '1': 'HI_IN_ELECTRIC_SHUTTER_20SHOTS_SEC',
                                                              '2': 'HI_IN_ELECTRIC_SHUTTER_15SHOTS_SEC',
                                                              '3': 'HI_IN_ELECTRIC_SHUTTER_10SHOTS_SEC',
                                                              '4': 'HI_IN_ELECTRIC_SHUTTER_5SHOTS_SEC'}},
 'setting_drive_mode_dial_mid_in_electric_shutter': {'property_id': 1432,
                                                     'getter_va': 42277332,
                                                     'ram_va': 129568152,
                                                     'size': 4,
                                                     'enums': {'0': 'MID_IN_ELECTRIC_SHUTTER_30SHOTS_SEC',
                                                               '1': 'MID_IN_ELECTRIC_SHUTTER_20SHOTS_SEC',
                                                               '2': 'MID_IN_ELECTRIC_SHUTTER_15SHOTS_SEC',
                                                               '3': 'MID_IN_ELECTRIC_SHUTTER_10SHOTS_SEC',
                                                               '4': 'MID_IN_ELECTRIC_SHUTTER_5SHOTS_SEC'}},
 'setting_drive_mode_dial_lo_in_electric_shutter': {'property_id': 1433,
                                                    'getter_va': 42277372,
                                                    'ram_va': 129568192,
                                                    'size': 4,
                                                    'enums': {'0': 'LO_IN_ELECTRIC_SHUTTER_30SHOTS_SEC',
                                                              '1': 'LO_IN_ELECTRIC_SHUTTER_20SHOTS_SEC',
                                                              '2': 'LO_IN_ELECTRIC_SHUTTER_15SHOTS_SEC',
                                                              '3': 'LO_IN_ELECTRIC_SHUTTER_10SHOTS_SEC',
                                                              '4': 'LO_IN_ELECTRIC_SHUTTER_5SHOTS_SEC'}}}


class RamProofs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evidence = m.load_evidence()
        cls.rows = m.parse_maps(maps_text())

    @property
    def stock(self):
        return stock_bytes()

    @property
    def custom(self):
        return custom_bytes()

    def test_exact_extended_inventory_and_original_fields_preserved(self):
        import hashlib
        import json
        self.assertEqual(len(self.evidence['fields']), 15)
        self.assertEqual(sum(f['size'] for f in self.evidence['fields']), 121)
        self.assertEqual(len(self.evidence['proofs']), 162)
        original = json.dumps(self.evidence['fields'][:9], sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(hashlib.sha256(original).hexdigest(), 'd0d88c8c5a8058971fbb1b8073393056116fd947f6bfb740cb170ca99176969d')
        self.assertEqual({f['name'] for f in self.evidence['fields'][9:]}, set(NEW_FIELDS))
        for f in self.evidence['fields'][9:]:
            with self.subTest(field=f['name']):
                self.assertEqual({k:f[k] for k in NEW_FIELDS[f['name']]}, NEW_FIELDS[f['name']])
                self.assertEqual(m.getter_address(m.window(self.stock, f['getter_va'], 20), f['getter_va']), f['ram_va'])
                self.assertTrue(all(any(p['va'] == va and p['size'] == size for p in self.evidence['proofs'])
                                    for va, size in f['proof_ranges']))

    def test_six_size_bindings_use_property_getter_and_four_byte_store(self):
        for f in self.evidence['fields'][9:]:
            with self.subTest(field=f['name']):
                start, size = f['proof_ranges'][1]
                self.assertEqual(size, 152)
                code = m.window(self.stock, start, size)
                # Reviewed AArch64: BL cache getter, MOV W0, property id,
                # MOV X4,#4 for the property copy, then STR W19,[X0].
                pc = start + 44
                self.assertEqual(struct.unpack_from('<I', code, 44)[0],
                                 0x94000000 | (((f['getter_va']-pc)//4) & 0x3ffffff))
                self.assertEqual(struct.unpack_from('<I', code, 60)[0], 0x52800000 | (f['property_id'] << 5))
                self.assertEqual(code[96:100].hex(), '840080d2')
                self.assertEqual(code[-4:].hex(), '130000b9')
                self.assertIn(f'{start+96:x}: mov x4, #4', f['size_binding_assembly'])
                self.assertIn(f'{start+148:x}: str w19, [x0]', f['size_binding_assembly'])

    def test_each_new_enum_and_truncated_cache_fail_closed(self):
        import json
        saved = json.loads(Path(__file__).with_name('lens_c932_afc_hi_snapshot.json').read_text())
        blobs = {k:bytes.fromhex(v) for k,v in saved['raw_fields_hex'].items()}
        for name, f in NEW_FIELDS.items():
            for value, label in f['enums'].items():
                with self.subTest(field=name, value=value):
                    changed = dict(blobs, **{name:struct.pack('<I', int(value))})
                    self.assertEqual(m.decode_caches(self.evidence, changed)[name], {'raw_u32':int(value), 'enum':label})
            for length in (0, 1, 2, 3, 5):
                with self.subTest(field=name, length=length), self.assertRaisesRegex(ValueError, 'truncated cache'):
                    m.decode_caches(self.evidence, dict(blobs, **{name:bytes(length)}))
            with self.assertRaisesRegex(ValueError, 'cache set'):
                m.decode_caches(self.evidence, {k:v for k,v in blobs.items() if k != name})

    def test_synthetic_layout_and_all_stock_scoped_proofs(self):
        result = verify_fixture(self.stock, self.custom, self.evidence)
        self.assertTrue(result['original_loads_equal'])
        self.assertEqual(result['proof_ranges_equal'], len(self.evidence['proofs']))
        self.assertFalse(result['full_live_image_identity_verified'])

    def test_synthetic_layout_is_not_the_real_custom_image(self):
        with self.assertRaisesRegex(ValueError, 'stock digest'):
            m.verify_images(self.stock, self.custom, self.evidence)
        changed = bytearray(self.custom)
        changed[4096] ^= 1
        with self.assertRaisesRegex(ValueError, 'Custom-LUT digest'):
            verify_fixture(self.stock, bytes(changed), self.evidence)

    def test_enum_labels_are_bound_to_stock_table_bytes(self):
        evidence = copy.deepcopy(self.evidence)
        evidence['fields'][3]['enums']['2'] = 'INVENTED_AF_C'
        with self.assertRaisesRegex(ValueError, 'enum label'):
            verify_fixture(self.stock, self.custom, evidence)

    def test_getter_addresses_are_in_bss_not_registration_data(self):
        expected = [0x7c0fba0, 0x7c4ad18, 0x7ba9290, 0x7b92580,
                    0x7b90d18, 0x7b90e10, 0x7c17530, 0x7c175b0, 0x7c1c5e8]
        for f, address in zip(self.evidence['fields'], expected):
            with self.subTest(field=f['name']):
                self.assertEqual(m.getter_address(m.window(self.stock, f['getter_va'], 20), f['getter_va']), address)
                self.assertNotEqual(f['registration_va'], address)

    def test_getter_decoder_rejects_register_clobbers_and_other_instructions(self):
        f = self.evidence['fields'][0]
        raw = m.window(self.stock, f['getter_va'], 20)
        for offset in range(0, 20, 4):
            damaged = bytearray(raw)
            damaged[offset:offset+4] = b'\x1f\x20\x03\xd5'  # NOP
            with self.assertRaises(ValueError):
                m.getter_address(damaged, f['getter_va'])
        with self.assertRaises(ValueError):
            m.getter_address(raw[:-1], f['getter_va'])

    def test_property_setter_store_and_raw_lens_response(self):
        # Success path: response word at +0x3c is zero-extended into output +12.
        self.assertEqual(m.window(self.stock, 0x3329cd4, 8).hex(), 'a07b4079600e00b9')
        # The named lens-id update takes output+12 (stack+0x4c), not a guessed capability.
        self.assertEqual(m.window(self.stock, 0x2f875bc, 8).hex(), 'e0038452a14f40b9')
        self.assertEqual(m.window(self.stock, 0x2f874e0, 8).hex(), '600240f9140000b9')
        self.assertEqual(m.window(self.stock, 0x2b5e070, 8).hex(), 'a02b40f9130000b9')
        # Name copy has an explicit 65-byte extent; this is not std::string pointer chasing.
        self.assertEqual(m.window(self.stock, 0x2d00f4c, 4).hex(), '220880d2')
        for pc in (0x2b0105c, 0x2ab268c, 0x2b6cef4, 0x2b711dc):
            self.assertEqual(m.window(self.stock, pc, 8).hex(), 'a02b40f9130000b9')
        for pc in (0x261cc54, 0x2c387c0, 0x26becb0):
            self.assertEqual(m.window(self.stock, pc, 8).hex(), '600240f9140000b9')

    def test_nine_recorded_file_maps_join_but_do_not_authorize_cache_reads(self):
        rows = m.parse_maps(maps_text(False))
        self.assertEqual(m.layout_join(rows, self.custom), BASE)
        with self.assertRaises(ValueError):
            m.plan_cache_reads(rows, BASE, self.custom, self.evidence)

    def test_complete_current_maps_authorize_only_bounded_private_bss(self):
        self.assertEqual(m.layout_join(self.rows, self.custom), BASE)
        plan = m.plan_cache_reads(self.rows, BASE, self.custom, self.evidence)
        self.assertEqual(len(plan), 15)
        self.assertEqual(sum(r['size'] for r in plan), 121)
        self.assertEqual(plan[0]['address'], BASE + 0x7c0fba0)

    def test_bss_device_shared_named_and_outside_maps_rejected(self):
        for changes in ({'perms': 'rw-s'}, {'perms': 'r--p'}, {'path': '/dev/mem'},
                        {'path': '[heap]'}, {'inode': 42}, {'device': '01:01'},
                        {'offset': 4096}, {'start': BASE}, {'end': BASE + 0x9600000}):
            rows = copy.deepcopy(self.rows)
            row = next(r for r in rows if not r['path'])
            row.update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                m.plan_cache_reads(rows, BASE, self.custom, self.evidence)

    def test_map_parser_rejects_malformed_overlapping_and_unaligned_rows(self):
        for text in ('', 'bad', maps_text() + '\n' + maps_text(), maps_text().replace(f'{BASE:x}', f'{BASE+1:x}', 1)):
            with self.assertRaises(ValueError):
                m.parse_maps(text)

    def test_layout_rejects_wrong_offsets_permissions_identity_and_missing_loads(self):
        for key, value in (('offset', 4096), ('perms', 'rwxp'), ('inode', 33), ('path', '/usr/lib/appFw.so (deleted)')):
            rows = copy.deepcopy(self.rows)
            rows[0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                m.layout_join(rows, self.custom)
        with self.assertRaises(ValueError):
            m.layout_join(self.rows[:-1], self.custom)

    def test_enum_semantics_do_not_confuse_drive_with_burst_speed(self):
        fields = {f['name']: f for f in self.evidence['fields']}
        self.assertEqual(fields['setting_focus_mode_menu_dial']['enums']['2'], 'FOCUS_MODE_MENU_DIAL_AF_C')
        self.assertEqual(fields['setting_time_shift']['enums']['0'], 'TIME_SHIFT_ON')
        self.assertEqual(fields['spot_boost_shooting_mode']['enums']['1'], 'SPOT_BOOST_SHOOTING_MODE_ON')
        self.assertEqual(fields['lens_information_pro_lens_type']['enums']['0'], 'LENS_INFORMATION_PRO_LENS_TYPE_EMOUNT')
        self.assertFalse(any(s.endswith(('_HI', '_HI_PLUS', '_MID', '_LO'))
                             for s in fields['setting_menu_drive_mode']['enums'].values()))

    def test_decode_preserves_unknowns_and_refuses_short_or_unterminated_data(self):
        blobs = {f['name']: (b'Fixture Lens\0' + bytes(52) if f['size'] == 65 else struct.pack('<I', 2)) for f in self.evidence['fields']}
        result = m.decode_caches(self.evidence, blobs)
        self.assertEqual(result['raw_16_bit_id_candidate'], 2)
        self.assertFalse(result['cache_freshness_verified'])
        self.assertIsNone(result['cp_capability_vector'])
        blobs['current_lens_id'] = struct.pack('<I', 0x12345678)
        self.assertIsNone(m.decode_caches(self.evidence, blobs)['raw_16_bit_id_candidate'])
        blobs['current_lens_name'] = b'X' * 65
        with self.assertRaises(ValueError):
            m.decode_caches(self.evidence, blobs)
        blobs['current_lens_name'] = b''
        with self.assertRaises(ValueError):
            m.decode_caches(self.evidence, blobs)

    def test_elf_mapping_rejects_bss_as_file_backed(self):
        with self.assertRaises(ValueError):
            m.file_offset(self.stock, 0x7c0fba0, 4)
        with self.assertRaises(ValueError):
            m.phdrs(self.custom[:4096])


class ProbeProtocol(unittest.TestCase):
    """Sanitized model with mandatory injected in-memory transport; no SSH."""
    @classmethod
    def setUpClass(cls):
        import lens_probe_protocol_fixture
        cls.probe = lens_probe_protocol_fixture
        cls.custom = custom_bytes()
        cls.evidence = m.load_evidence()

    def protocol_bytes(self, complete_maps=True, good_size=True):
        p = self.probe
        stat = '522 (im.elf) ' + ' '.join(['S'] + ['0'] * 18 + ['123456']) + '\n'
        maps_part = (stat + maps_text(complete_maps) + '\nMAPS_END\n').encode()
        result = b'lrwxrwxrwx 1 root root 0 Jan 1 00:00 /proc/522/exe -> /usr/bin/im.elf\nPID 522\n' + maps_part
        if not complete_maps:
            return result
        size = len(self.custom) if good_size else len(self.custom) + 1
        result += f'-rwxr-xr-x 1 root root {size} Jan 1 00:00 /usr/lib/appFw.so\n'.encode()
        if not good_size:
            return result
        def frame(raw, label):
            return raw + ('\nEND_' + label + '\n').encode()
        result += frame(self.custom[:4096], 'FILE_HEADER')
        ph = struct.unpack_from('<Q', self.custom, 32)[0]
        result += frame(self.custom[ph:ph+560], 'PHT')
        for o, n in p.note_ranges(self.custom):
            result += frame(self.custom[o:o+n], 'BUILD_ID')
        result += maps_part
        result += frame(self.custom[:4096], 'LIVE_HEADER')
        for i, proof in enumerate(self.evidence['proofs']):
            if proof['va'] < 0x4978d7d:
                result += frame(m.window(self.custom, proof['va'], proof['size']), f'CODE_{i}')
        # Exactly one maps/start frame before and after the fifteen-cache batch.
        result += maps_part
        for i, f in enumerate(self.evidence['fields']):
            result += frame(bytes(f['size']), f'CACHE_{i}')
        return result + maps_part + b'PROBE_DONE\n'

    def fake_run(self, stream, stderr=b''):
        import contextlib
        import io
        import tempfile
        from unittest.mock import patch
        sent = io.BytesIO()
        class Input:
            def write(self, data):
                return sent.write(data)
            def flush(self):
                pass
            def close(self):
                pass
        class Process:
            stdin = Input()
            stdout = io.BytesIO(stream)
            def poll(self):
                return 0
            def wait(self, timeout=None):
                return 0
            def kill(self):
                pass
        def launch(*args, **kwargs):
            kwargs['stderr'].write(stderr)
            return Process()
        from unittest.mock import Mock
        transport = Mock(side_effect=launch)
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            result = self.probe.run_once(Path(d), self.custom, self.evidence, launch=transport)
            with self.assertRaises(FileExistsError):
                self.probe.run_once(Path(d), self.custom, self.evidence, launch=transport)
            self.assertEqual(transport.call_count, 1)
        return result, sent.getvalue()

    def test_full_mocked_protocol_is_read_only_and_lf_only(self):
        result, sent = self.fake_run(self.protocol_bytes())
        self.assertEqual(result['status'], 'captured')
        self.assertFalse(result['snapshot_atomic'])
        self.assertFalse(result['full_live_image_identity_verified'])
        self.assertFalse(result['installed_regular_file_identity_verified'])
        self.assertTrue(result['loaded_scoped_instruction_identity_verified'])
        self.assertNotIn(b'\r', sent)
        self.assertNotIn(b' of=', sent)
        for prohibited in (b'/dev/mem', b'fastboot', b'flash', b'chmod', b'kill ', b'ulogio'):
            self.assertNotIn(prohibited, sent)
        self.assertEqual(sent.count(b'END_CACHE_'), 15)
        self.assertEqual(sent.count(b'cat /proc/$pid/maps'), 4)
        batch = sent.split(b'END_CACHE_0', 1)[1].split(b'END_CACHE_14', 1)[0]
        self.assertNotIn(b'cat /proc/$pid/maps', batch)

    def test_each_new_cache_bad_framing_or_truncation_never_retries(self):
        stream = self.protocol_bytes()
        for i in range(9, 15):
            marker = f'\nEND_CACHE_{i}\n'.encode()
            start = stream.index(marker) - 4
            for broken in (stream[:start+3], stream.replace(marker, b'\nBAD_FRAME\n', 1)):
                with self.subTest(cache=i, length=len(broken)):
                    result, sent = self.fake_run(broken)
                    self.assertEqual(result['status'], 'failed_closed_no_retry')
                    self.assertEqual(result['ssh_attempts'], 1)
                    self.assertIs(result['retry_allowed'], False)
                    self.assertIs(result['camera_writes'], False)
                    self.assertNotIn('cached_values', result)
                    self.assertNotIn(b' of=', sent)
                    self.assertNotIn(b'/dev/mem', sent)

    def test_changed_final_maps_or_start_fail_closed(self):
        stream = self.protocol_bytes()
        for old, new in ((b'123456', b'123457'), (b'rw-p 00000000 00:00', b'r--p 00000000 00:00')):
            index = stream.rfind(old)
            self.assertGreaterEqual(index, 0)
            changed = stream[:index] + stream[index:].replace(old, new, 1)
            result, sent = self.fake_run(changed)
            self.assertEqual(result['status'], 'failed_closed_no_retry')
            self.assertNotIn('cached_values', result)
            self.assertNotIn(b'PROBE_DONE', sent)

    def test_bad_executable_identity_never_reads_mem(self):
        result, sent = self.fake_run(self.protocol_bytes().replace(b' -> /usr/bin/im.elf', b' -> /usr/bin/other'))
        self.assertEqual(result['status'], 'failed_closed_no_retry')
        self.assertNotIn(b'/mem', sent)

    def test_scoped_code_corruption_fails_closed(self):
        stream = self.protocol_bytes()
        proof = self.evidence['proofs'][0]
        code = m.window(self.custom, proof['va'], proof['size'])
        start = stream.index(b'END_LIVE_HEADER\n') + len(b'END_LIVE_HEADER\n')
        self.assertEqual(stream[start:start+len(code)], code)
        stream = stream[:start] + bytes([stream[start] ^ 1]) + stream[start+1:]
        result, _ = self.fake_run(stream)
        self.assertEqual(result['status'], 'failed_closed_no_retry')
        self.assertNotIn('cached_values', result)

    def test_missing_anonymous_bss_never_reads_mem(self):
        result, sent = self.fake_run(self.protocol_bytes(complete_maps=False))
        self.assertEqual(result['status'], 'failed_closed_no_retry')
        self.assertNotIn(b'/mem', sent)

    def test_wrong_installed_image_never_reads_mem(self):
        result, sent = self.fake_run(self.protocol_bytes(good_size=False))
        self.assertEqual(result['status'], 'failed_closed_no_retry')
        self.assertNotIn(b'/mem', sent)

    def test_connection_timeout_is_one_attempt_zero_retries(self):
        result, sent = self.fake_run(b'', b'ssh: connect to host: Connection timed out\n')
        self.assertEqual(result['status'], 'connection_timed_out_no_retry')
        self.assertEqual(result['ssh_attempts'], 1)
        self.assertFalse(result['retry_allowed'])
        self.assertNotIn(b'/mem', sent)

    def test_build_id_note_absence_is_explicit(self):
        self.assertEqual(self.probe.note_ranges(self.custom), [])


if __name__ == '__main__':
    unittest.main()
