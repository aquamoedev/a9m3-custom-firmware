"""Offline real-ID regression: saved AP facts are not observed CP capabilities."""
import ast
import hashlib
import json
from pathlib import Path
import re
import unittest

import lens_ram_readonly as ram
import lens_c932_replay as model

HERE = Path(__file__).resolve().parent
PROFILES = ('stock', 'cadence_only', 'mask_bypass_diagnostic')


def decode_saved(blobs):
    evidence = ram.load_evidence()
    original_names = set(json.loads((HERE / 'lens_c932_snapshot.json').read_text())['raw_fields_hex'])
    if set(blobs) == original_names:
        evidence = dict(evidence, fields=[f for f in evidence['fields'] if f['name'] in original_names])
    return ram.decode_caches(evidence, blobs)


class SavedCapture(unittest.TestCase):
    def test_exact_nine_fields_and_observation_boundaries(self):
        saved = json.loads((HERE / 'lens_c932_snapshot.json').read_text())
        values = {
            'current_lens_id': ('32c90000', 0xC932, None),
            'lens_version': ('03000900', 589827, None),
            'setting_focus_mode_menu_dial': ('06000000', 6, 'FOCUS_MODE_MENU_DIAL_MF'),
            'setting_menu_drive_mode': ('00000000', 0, 'DRIVE_MODE_1_IMAGE_SHOOTING'),
            'setting_time_shift': ('01000000', 1, 'TIME_SHIFT_OFF'),
            'spot_boost_shooting_mode': ('00000000', 0, 'SPOT_BOOST_SHOOTING_MODE_OFF'),
            'timeshift_prohibited_status': ('00000000', 0, 'TIMESHIFT_PROHIBITED_STATUS_NOT_PROHIBITED'),
            'lens_information_pro_lens_type': ('05000000', 5, 'LENS_INFORMATION_PRO_LENS_TYPE_INVALID'),
        }
        blobs = {k: bytes.fromhex(v) for k, v in saved['raw_fields_hex'].items()}
        self.assertEqual(set(blobs), set(values) | {'current_lens_name'})
        decoded = decode_saved(blobs)
        self.assertEqual(decoded, saved['decoded'])
        for name, (raw, value, enum) in values.items():
            with self.subTest(field=name):
                self.assertEqual(blobs[name].hex(), raw)
                self.assertEqual(decoded[name], {'raw_u32': value, 'enum': enum})
        self.assertEqual(blobs['current_lens_name'], b'SAMYANG AF 35mm F2.8'.ljust(65, b'\0'))
        self.assertEqual(decoded['current_lens_name'], 'SAMYANG AF 35mm F2.8')
        self.assertEqual(decoded['raw_16_bit_id_candidate'], 0xC932)
        self.assertIs(decoded['cache_freshness_verified'], False)
        for key in ('cp_capability_vector', 'effective_burst_limit'):
            self.assertIsNone(decoded[key])
        for key in ('camera_writes', 'snapshot_atomic', 'retry_allowed',
                    'full_live_image_identity_verified', 'installed_regular_file_identity_verified'):
            self.assertIs(saved[key], False)
        self.assertIs(saved['loaded_scoped_instruction_identity_verified'], True)
        for key, value in {'elapsed_seconds': 1.516, 'ssh_attempts': 1,
                           'offline_proof_ranges': 91, 'loaded_instruction_ranges': 70,
                           'raw_capture_sha256': 'd0db4cce3737b32f4be914c8a3f66b6f899d86ef1e778d158b39edb6e6c7728e'}.items():
            self.assertEqual(saved[key], value)

    def test_afc_cont_exact_nine_fields_and_observation_boundaries(self):
        saved = json.loads((HERE / 'lens_c932_afc_cont_snapshot.json').read_text())
        values = {
            'current_lens_id': ('32c90000', 51506, None),
            'lens_version': ('03000900', 589827, None),
            'setting_focus_mode_menu_dial': ('02000000', 2, 'FOCUS_MODE_MENU_DIAL_AF_C'),
            'setting_menu_drive_mode': ('01000000', 1, 'DRIVE_MODE_CONT_SHOOTING'),
            'setting_time_shift': ('01000000', 1, 'TIME_SHIFT_OFF'),
            'spot_boost_shooting_mode': ('00000000', 0, 'SPOT_BOOST_SHOOTING_MODE_OFF'),
            'timeshift_prohibited_status': ('00000000', 0, 'TIMESHIFT_PROHIBITED_STATUS_NOT_PROHIBITED'),
            'lens_information_pro_lens_type': ('05000000', 5, 'LENS_INFORMATION_PRO_LENS_TYPE_INVALID'),
        }
        blobs = {k: bytes.fromhex(v) for k, v in saved['raw_fields_hex'].items()}
        self.assertEqual(set(blobs), set(values) | {'current_lens_name'})
        decoded = decode_saved(blobs)
        self.assertEqual(decoded, saved['decoded'])
        for name, (raw, value, enum) in values.items():
            with self.subTest(field=name):
                self.assertEqual(blobs[name].hex(), raw)
                self.assertEqual(decoded[name], {'raw_u32': value, 'enum': enum})
        self.assertEqual(blobs['current_lens_name'], b'SAMYANG AF 35mm F2.8'.ljust(65, b'\0'))
        self.assertEqual(decoded['current_lens_name'], 'SAMYANG AF 35mm F2.8')
        self.assertEqual(decoded['raw_16_bit_id_candidate'], 0xC932)
        self.assertIs(decoded['cache_freshness_verified'], False)
        for key in ('cp_capability_vector', 'effective_burst_limit'):
            self.assertIsNone(decoded[key])
            self.assertIsNone(saved[key])
        for key in ('camera_writes', 'snapshot_atomic', 'retry_allowed',
                    'full_live_image_identity_verified', 'installed_regular_file_identity_verified',
                    'ap_cache_distinguishes_hiplus_tier', 'cache_freshness_verified'):
            self.assertIs(saved[key], False)
        self.assertIs(saved['loaded_scoped_instruction_identity_verified'], True)
        for key, value in {
                'schema': 1, 'status': 'captured', 'elapsed_seconds': 1.719, 'ssh_attempts': 1,
                'offline_proof_ranges': 91, 'loaded_instruction_ranges': 70,
                'operator_reported_mode': 'AF-C + Hi+',
                'raw_capture_sha256': 'a09332e2050c457d0bb035dedf91e03dd5a8d9f203403e2bfeb7edc198899346',
                'observed_changes_vs_mf_single_shot': [
                    'setting_focus_mode_menu_dial', 'setting_menu_drive_mode']}.items():
            self.assertEqual(saved[key], value)

    def test_afc_cont_only_two_fields_changed(self):
        before = json.loads((HERE / 'lens_c932_snapshot.json').read_text())
        after = json.loads((HERE / 'lens_c932_afc_cont_snapshot.json').read_text())
        old, new = before['raw_fields_hex'], after['raw_fields_hex']
        self.assertEqual(set(old), set(new))
        changed = {key for key in old if old[key] != new[key]}
        self.assertEqual(changed, {'setting_focus_mode_menu_dial', 'setting_menu_drive_mode'})
        self.assertEqual(changed, set(after['observed_changes_vs_mf_single_shot']))
        self.assertEqual(len(set(old) - changed), 7)
        for key in set(old) - changed:
            with self.subTest(unchanged=key):
                self.assertEqual(old[key], new[key])
                self.assertEqual(bytes.fromhex(old[key]), bytes.fromhex(new[key]))
        for key, prior, current in (
                ('setting_focus_mode_menu_dial', (6, 'FOCUS_MODE_MENU_DIAL_MF'),
                 (2, 'FOCUS_MODE_MENU_DIAL_AF_C')),
                ('setting_menu_drive_mode', (0, 'DRIVE_MODE_1_IMAGE_SHOOTING'),
                 (1, 'DRIVE_MODE_CONT_SHOOTING'))):
            for saved, (value, enum) in ((before, prior), (after, current)):
                self.assertEqual(int.from_bytes(bytes.fromhex(saved['raw_fields_hex'][key]), 'little'), value)
                self.assertEqual(saved['decoded'][key], {'raw_u32': value, 'enum': enum})

    def test_observed_focus_enums_in_offline_stock_ap_replay(self):
        # Reuse the AP Unicorn subclass with bounded stock focus-message instructions.
        # This is NOT a live CP observation; other replay inputs are controlled, not captured.
        from test_lens_stage2_boundaries import FocusAP
        ap = FocusAP(model.builder.STOCK_AP.read_bytes())
        for fixture, ap_mode, cp_still_mode in (
                ('lens_c932_snapshot.json', 6, 0),
                ('lens_c932_afc_cont_snapshot.json', 2, 3)):
            with self.subTest(fixture=fixture):
                saved = json.loads((HERE / fixture).read_text())
                blobs = {k: bytes.fromhex(v) for k, v in saved['raw_fields_hex'].items()}
                observed = decode_saved(blobs)
                mode = observed['setting_focus_mode_menu_dial']['raw_u32']
                self.assertEqual(mode, ap_mode)
                message = ap.focus(mode, change=0, shooting=0, spot=0)
                self.assertEqual(message[8], cp_still_mode)
                self.assertEqual(ap.trace[0], 0x330ADF4)
                self.assertTrue(all(0x330ADF4 <= pc < 0x330B040 for pc in ap.trace))

    def test_afc_hi_exact_fifteen_fields_and_capture_metadata(self):
        saved = json.loads((HERE / 'lens_c932_afc_hi_snapshot.json').read_text())
        blobs = {k:bytes.fromhex(v) for k,v in saved['raw_fields_hex'].items()}
        self.assertEqual(len(blobs), 15)
        self.assertEqual(sum(map(len, blobs.values())), 121)
        self.assertEqual(decode_saved(blobs), saved['decoded'])
        expected = {'setting_drive_mode_cont_shooting': {'raw_u32': 1, 'enum': 'DRIVE_MODE_CONT_SHOOTING_OPTION_HI'},
 'setting_drive_mode_cont_shooting_limited': {'raw_u32': 2,
                                              'enum': 'DRIVE_MODE_CONT_SHOOTING_LIMITED_OPTION_LOW'},
 'setting_drive_mode_dial_hi_plus_in_electric_shutter': {'raw_u32': 0,
                                                         'enum': 'HI_PLUS_IN_ELECTRIC_SHUTTER_120SHOTS_SEC'},
 'setting_drive_mode_dial_hi_in_electric_shutter': {'raw_u32': 0,
                                                    'enum': 'HI_IN_ELECTRIC_SHUTTER_30SHOTS_SEC'},
 'setting_drive_mode_dial_mid_in_electric_shutter': {'raw_u32': 2,
                                                     'enum': 'MID_IN_ELECTRIC_SHUTTER_15SHOTS_SEC'},
 'setting_drive_mode_dial_lo_in_electric_shutter': {'raw_u32': 4,
                                                    'enum': 'LO_IN_ELECTRIC_SHUTTER_5SHOTS_SEC'}}
        for name, value in expected.items():
            with self.subTest(field=name):
                self.assertEqual(saved['decoded'][name], value)
                self.assertEqual(blobs[name], value['raw_u32'].to_bytes(4, 'little'))
        for key, value in {
            'schema':1, 'status':'captured', 'operator_reported_mode':'AF-C + H (Hi)',
            'elapsed_seconds':2.141, 'ssh_attempts':1, 'cache_read_bytes':121,
            'field_count':15, 'proof_range_count':162, 'offline_proof_ranges':162,
            'loaded_instruction_ranges':123,
            'raw_capture_sha256':'c1017bd846184c6e01805f64c3a38477fbdd844718a6c49016fad20869e57259'
        }.items():
            self.assertEqual(saved[key], value)
        self.assertEqual(saved['custom_elf_layout'], json.loads((HERE / 'lens_c932_afc_cont_snapshot.json').read_text())['custom_elf_layout'])
        for key in ('retry_allowed','camera_writes','snapshot_atomic','full_live_image_identity_verified',
                    'installed_regular_file_identity_verified','cache_freshness_verified'):
            self.assertIs(saved[key], False)
        self.assertIs(saved['loaded_scoped_instruction_identity_verified'], True)
        self.assertIs(saved['ap_cache_distinguishes_hiplus_tier'], True)
        for key in ('cp_capability_vector','effective_burst_limit'):
            self.assertIsNone(saved[key])
            self.assertIsNone(saved['decoded'][key])
        self.assertNotIn('verified_load_bias', saved)

    def test_afc_hi_original_nine_verbatim_and_same_two_mf_differences(self):
        mf, plus, hi = [json.loads((HERE / name).read_text()) for name in
                       ('lens_c932_snapshot.json','lens_c932_afc_cont_snapshot.json','lens_c932_afc_hi_snapshot.json')]
        names = set(plus['raw_fields_hex'])
        self.assertEqual(len(names), 9)
        for key in ('raw_fields_hex','decoded'):
            self.assertEqual({n:hi[key][n] for n in names}, {n:plus[key][n] for n in names})
            self.assertEqual({n for n in names if mf[key][n] != hi[key][n]},
                             {'setting_focus_mode_menu_dial','setting_menu_drive_mode'})
        self.assertEqual(hi['observed_changes_vs_mf_single_shot'], plus['observed_changes_vs_mf_single_shot'])

    def test_afc_hi_ap_settings_are_not_cadence_cap_or_live_tier_differential(self):
        saved = json.loads((HERE / 'lens_c932_afc_hi_snapshot.json').read_text())
        self.assertEqual(saved['evidence_boundaries'], {
            'continuous_shooting_caches_are_ap_settings':True,
            'measured_sensor_cadence_verified':False,
            'lens_dependent_effective_fps_cap_verified':False,
            'live_hi_plus_to_hi_differential_on_six_new_caches':False,
            'earlier_captures_probed_new_caches':False})
        from test_lens_ram_readonly import NEW_FIELDS
        for fixture in ('lens_c932_snapshot.json','lens_c932_afc_cont_snapshot.json'):
            prior = json.loads((HERE / fixture).read_text())
            self.assertTrue(set(NEW_FIELDS).isdisjoint(prior['raw_fields_hex']))
            self.assertTrue(set(NEW_FIELDS).isdisjoint(prior['decoded']))
        self.assertIs(saved['decoded']['cache_freshness_verified'], False)

    def test_afc_hiplus_fifteen_fields_and_capture_metadata(self):
        saved = json.loads((HERE / 'lens_c932_afc_hiplus_15cache_snapshot.json').read_text())
        hi = json.loads((HERE / 'lens_c932_afc_hi_snapshot.json').read_text())
        self.assertEqual(set(saved), set(hi))
        blobs = {name: bytes.fromhex(raw) for name, raw in saved['raw_fields_hex'].items()}
        self.assertEqual(set(blobs), set(hi['raw_fields_hex']))
        self.assertEqual(len(blobs), 15)
        self.assertEqual(sum(map(len, blobs.values())), 121)
        self.assertEqual(decode_saved(blobs), saved['decoded'])
        for key, value in {
                'schema': 1, 'status': 'captured', 'operator_reported_mode': 'AF-C + Hi+',
                'elapsed_seconds': 2.234, 'ssh_attempts': 1, 'cache_read_bytes': 121,
                'field_count': 15, 'proof_range_count': 162, 'offline_proof_ranges': 162,
                'loaded_instruction_ranges': 123,
                'raw_capture_sha256': 'e79bcc482e280777876f1d2c27e9c1144ed06b455d70b7c147831f5a88500851',
        }.items():
            self.assertEqual(saved[key], value)
        self.assertEqual(saved['authority'], hi['authority'])
        self.assertEqual(saved['custom_elf_layout'], hi['custom_elf_layout'])
        self.assertEqual(saved['observed_changes_vs_mf_single_shot'],
                         hi['observed_changes_vs_mf_single_shot'])
        for key in ('retry_allowed', 'camera_writes', 'snapshot_atomic',
                    'full_live_image_identity_verified', 'installed_regular_file_identity_verified',
                    'cache_freshness_verified'):
            self.assertIs(saved[key], False)
        self.assertIs(saved['loaded_scoped_instruction_identity_verified'], True)
        self.assertIs(saved['ap_cache_distinguishes_hiplus_tier'], True)
        self.assertNotIn('verified_load_bias', saved)

    def test_afc_hi_to_hiplus_exact_one_of_fifteen_raw_differential(self):
        hi, plus = [json.loads((HERE / name).read_text()) for name in
                    ('lens_c932_afc_hi_snapshot.json', 'lens_c932_afc_hiplus_15cache_snapshot.json')]
        field = 'setting_drive_mode_cont_shooting'
        self.assertEqual(len(hi['raw_fields_hex']), 15)
        self.assertEqual(set(hi['raw_fields_hex']), set(plus['raw_fields_hex']))
        for section in ('raw_fields_hex', 'decoded'):
            self.assertEqual(set(hi[section]), set(plus[section]))
            self.assertEqual({n for n in hi[section] if hi[section][n] != plus[section][n]}, {field})
        for capture, raw, value, enum in (
                (hi, '01000000', 1, 'DRIVE_MODE_CONT_SHOOTING_OPTION_HI'),
                (plus, '00000000', 0, 'DRIVE_MODE_CONT_SHOOTING_OPTION_HI_PLUS')):
            self.assertEqual(capture['raw_fields_hex'][field], raw)
            self.assertEqual(capture['decoded'][field], {'raw_u32': value, 'enum': enum})
        unchanged = set(hi['raw_fields_hex']) - {field}
        self.assertEqual(len(unchanged), 14)
        for name in unchanged:
            with self.subTest(field=name):
                self.assertEqual(bytes.fromhex(hi['raw_fields_hex'][name]),
                                 bytes.fromhex(plus['raw_fields_hex'][name]))
                self.assertEqual(hi['decoded'][name], plus['decoded'][name])
        for name, raw, value, enum in (
                ('setting_drive_mode_cont_shooting_limited', '02000000', 2,
                 'DRIVE_MODE_CONT_SHOOTING_LIMITED_OPTION_LOW'),
                ('setting_drive_mode_dial_hi_plus_in_electric_shutter', '00000000', 0,
                 'HI_PLUS_IN_ELECTRIC_SHUTTER_120SHOTS_SEC'),
                ('setting_drive_mode_dial_hi_in_electric_shutter', '00000000', 0,
                 'HI_IN_ELECTRIC_SHUTTER_30SHOTS_SEC'),
                ('setting_drive_mode_dial_mid_in_electric_shutter', '02000000', 2,
                 'MID_IN_ELECTRIC_SHUTTER_15SHOTS_SEC'),
                ('setting_drive_mode_dial_lo_in_electric_shutter', '04000000', 4,
                 'LO_IN_ELECTRIC_SHUTTER_5SHOTS_SEC')):
            for capture in (hi, plus):
                self.assertEqual(capture['raw_fields_hex'][name], raw)
                self.assertEqual(capture['decoded'][name], {'raw_u32': value, 'enum': enum})

    def test_afc_hiplus_original_nine_match_capture_two_verbatim(self):
        second = json.loads((HERE / 'lens_c932_afc_cont_snapshot.json').read_text())
        names = set(second['raw_fields_hex'])
        self.assertEqual(len(names), 9)
        for fixture in ('lens_c932_afc_hi_snapshot.json', 'lens_c932_afc_hiplus_15cache_snapshot.json'):
            saved = json.loads((HERE / fixture).read_text())
            for section in ('raw_fields_hex', 'decoded'):
                self.assertEqual({n: saved[section][n] for n in names},
                                 {n: second[section][n] for n in names})

    def test_afc_hiplus_live_tier_differential_preserves_evidence_boundaries(self):
        saved = json.loads((HERE / 'lens_c932_afc_hiplus_15cache_snapshot.json').read_text())
        # AP setting changes do not measure cadence, lens caps, or CP capabilities.
        # LOW unchanged in Hi and Hi+ proves neither active nor lens-driven limiting.
        self.assertEqual(saved['evidence_boundaries'], {
            'continuous_shooting_caches_are_ap_settings': True,
            'measured_sensor_cadence_verified': False,
            'lens_dependent_effective_fps_cap_verified': False,
            'live_hi_to_hi_plus_differential_on_fifteen_caches': True,
            'first_two_captures_probed_new_caches': False,
            'limited_mode_active_verified': False,
            'limited_mode_lens_driven_verified': False,
        })
        for scope in (saved, saved['decoded']):
            self.assertIs(scope['cache_freshness_verified'], False)
            self.assertIsNone(scope['cp_capability_vector'])
            self.assertIsNone(scope['effective_burst_limit'])

    def test_sanitized_fixture_hygiene(self):
        # Descriptive SSH comments and ssh_attempts metadata are not transports.
        patterns = (
            r'(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b', r'"verified_load_bias"\s*:',
            r'-----BEGIN [^-\n]*PRIVATE KEY-----', r'\b(?:ssh|scp|sftp)\s+-',
            r'\b(?:ssh|https?|tcp)://', r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            r'\b[\w.-]+@[\w.-]+\.[A-Za-z]{2,}\b', r'\b[A-Za-z]:[\\/]',
            r'/(?:home|Users)/', r'\\\\[\w.-]+\\', r'\bid_(?:rsa|ed25519)\b',
            r'(?i)\b(?:serial(?:_number)?|endpoint|hostname|private_key)\s*[=:]\s*[\"\']?\w+',
        )
        for name in ('lens_c932_snapshot.json', 'lens_c932_afc_cont_snapshot.json',
                     'lens_c932_afc_hi_snapshot.json', 'lens_c932_afc_hiplus_15cache_snapshot.json',
                     'lens_ram_readonly_evidence.json',
                     'lens_probe_protocol_fixture.py', 'lens_c932_replay.py'):
            text = (HERE / name).read_text(encoding='utf-8')
            with self.subTest(file=name):
                for pattern in patterns:
                    self.assertIsNone(re.search(pattern, text), pattern)
                if name.endswith('.py'):
                    tree = ast.parse(text)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Import):
                            modules = [alias.name for alias in node.names]
                        elif isinstance(node, ast.ImportFrom):
                            modules = [node.module or '']
                        else:
                            continue
                        self.assertFalse(set(m.split('.')[0] for m in modules) &
                                         {'subprocess', 'socket', 'paramiko', 'requests', 'urllib', 'http', 'os'})
                    self.assertFalse(any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                                         and n.func.id in ('eval', 'exec', '__import__') for n in ast.walk(tree)))


class RealIdReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = model.builder.STOCK_CPAPP.read_bytes()
        cls.result = model.replay(cls.stock)

    def test_classifier_and_exact_command_masks(self):
        r = self.result
        self.assertEqual(r['id'], 0xC932)
        self.assertEqual(r['selector'], 0)
        self.assertEqual(r['classifier'], {
            'stock': {'flag': 1, 'predicate': 0},
            'cadence_only': {'flag': 1, 'predicate': 1},
            'mask_bypass_diagnostic': {'flag': 1, 'predicate': 0}})
        flagged = list(range(1, 65)) + [75, 76]
        ordinary = list(range(1, 77)) + list(range(78, 100)) + [107]
        self.assertEqual((len(flagged), len(ordinary)), (66, 99))
        self.assertEqual(r['commands'], {'stock': flagged, 'cadence_only': flagged,
                                        'mask_bypass_diagnostic': ordinary, 'sony_1f73': ordinary})
        self.assertEqual(r['stripped_commands'], list(range(65, 75)) + list(range(78, 100)) + [107])
        self.assertEqual(len(r['stripped_commands']), 33)
        self.assertIn(0x4A, r['stripped_commands'])
        self.assertEqual(r['mask_hex'], {
            'flagged': 'ffffffffffffffff000c00000000000000000000000000000000000000000000',
            'non_flagged_selector0': 'ffffffffffffffffffefffff0704000000000000000000000000000000000000'})

    def assert_wait(self, row, supported):
        self.assertEqual(row['supported_4a'], supported)
        self.assertEqual(row['opcode'], 0x4A if supported else 0x34)
        self.assertEqual(row['exclusion_q8'], 0 if supported else 8448)
        self.assertEqual(row['timer_arm'], [] if supported else [[3, 1031, 12283263, 1]])
        self.assertEqual(row['accepted_callbacks'], [0] if supported else [])
        self.assertEqual(row['focuswait_object'], '0x13b759c')
        self.assertEqual(row['move_trace'], ['0xb19b74', '0xaf70e4'])
        for pc in ('0xb193ce', '0xb18c32', '0xb1a238', '0xb2f860'):
            self.assertIn(pc, row['wait_trace'])

    def test_hypothesis_a_declared_command(self):
        for profile in PROFILES:
            with self.subTest(profile=profile):
                row = self.result['hypotheses']['A_declares_4a'][profile]
                self.assertEqual(row['id'], 0xC932)
                self.assertIs(row['declared_4a'], True)
                self.assert_wait(row, int(profile == 'mask_bypass_diagnostic'))

    def test_hypothesis_b_matches_low_capability_sony(self):
        control = self.result['sony_1f73_no_4a']
        self.assertEqual(control['id'], 0x1F73)
        self.assertIs(control['declared_4a'], False)
        self.assert_wait(control, 0)
        for profile in PROFILES:
            with self.subTest(profile=profile):
                row = self.result['hypotheses']['B_lacks_4a'][profile]
                self.assertEqual(row['id'], 0xC932)
                self.assert_wait(row, 0)
                self.assertEqual({k: v for k, v in row.items() if k != 'id'},
                                 {k: v for k, v in control.items() if k != 'id'})

    def test_native_archive_cadence_and_queued_mode(self):
        r = self.result
        self.assertEqual(r['archive']['file'], 'CX89601_CN2.bin')
        self.assertEqual(r['archive']['parameter_id'], '0x300af')
        evidence = json.loads((HERE / 'lens_archived_cadence_evidence.json').read_text())
        archive = next(x for x in evidence['regions'] if x['file'] == 'CX89601_CN2.bin')
        self.assertEqual(r['archive']['sha256'], archive['sha256'])
        self.assertEqual(r['archive']['parameter_sha256'], model.PARAM_SHA)
        for profile in PROFILES:
            fast = profile == 'cadence_only'
            expected = [{'mode': label, 'selector': selector, 'interval_ms': interval,
                         'queued_sequencer_mode': 2 if label == 'Hi+' and fast else 1}
                        for label, selector, interval in
                        (('Hi+', 3, 8 if fast else 33), ('Hi', 0, 33), ('Mid', 1, 66), ('Lo', 2, 200))]
            self.assertEqual(r['cadence'][profile], expected)

    def test_filters_and_diagnostic_instruction_boundary(self):
        filters = self.result['filters']
        self.assertEqual(set(filters['stock']), {'0xb2fe22', '0xb2fe6e'})
        for profile in PROFILES:
            self.assertEqual(filters[profile], filters['stock'])
            self.assertTrue(all(len(bytes.fromhex(v)) == 64 for v in filters[profile].values()))
        diagnostic = model.diagnostic_bypass(self.stock)
        offset = 0x450A3E - model.builder.CP_LOAD_BASE
        self.assertEqual(self.stock[offset:offset+2], bytes.fromhex('10b1'))
        self.assertEqual(diagnostic[offset:offset+2], bytes.fromhex('02e0'))
        self.assertEqual(diagnostic[:offset], self.stock[:offset])
        self.assertEqual(diagnostic[offset+2:], self.stock[offset+2:])

    def test_builder_unchanged_and_not_hardware_ready(self):
        builder = model.builder
        # Pin the base Git blob, normalizing checkout line endings, without Git or a subprocess.
        source = Path(builder.__file__).read_bytes().replace(b'\r\n', b'\n')
        blob = b'blob ' + str(len(source)).encode('ascii') + b'\0' + source
        self.assertEqual(hashlib.sha1(blob).hexdigest(), '8182ec18fb0f75f11f8336d41ad27012b62fbe0e')
        self.assertIs(self.result['hardware_ready'], False)
        tree = ast.parse(source)
        ready = [value for node in ast.walk(tree) if isinstance(node, ast.Dict)
                 for key, value in zip(node.keys, node.values)
                 if isinstance(key, ast.Constant) and key.value == 'hardware_ready']
        self.assertEqual(len(ready), 1)
        self.assertIs(ast.literal_eval(ready[0]), False)
        self.assertEqual(builder.PROFILE, 'experimental-id-cadence-only')
        self.assertEqual(len(builder.PATCHES), 1)
        self.assertEqual(builder.PATCHES[0]['va'], 0xB2FC9C)
        patched = builder.apply_patches(self.stock, builder.PROFILE, acknowledge_experimental=True)
        offset = 0xB2FC9C - builder.CP_LOAD_BASE
        self.assertEqual(self.stock[offset:offset+2], bytes.fromhex('0ed1'))
        self.assertEqual(patched[offset:offset+2], bytes.fromhex('0ee0'))
        self.assertEqual(patched[:offset+1], self.stock[:offset+1])
        self.assertEqual(patched[offset+2:], self.stock[offset+2:])
        with self.assertRaisesRegex(ValueError, 'Unknown profile'):
            builder.apply_patches(self.stock, 'mask_bypass_diagnostic', acknowledge_experimental=True)


if __name__ == '__main__':
    unittest.main()
