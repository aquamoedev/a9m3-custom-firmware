"""Self-contained AArch64 regressions: no firmware, audit-directory or live inputs.

The embedded direct-reference census is a bounded saved inventory, not proof
that indirect references are absent. Capstone decodes bytes, never executes them.
"""
import hashlib
import json
from pathlib import Path
import struct
import unittest

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

FIXTURE = Path(__file__).with_name('lens_ap_limited_audit_fixture.json')


class LimitedDriveAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = json.loads(FIXTURE.read_text(encoding='utf-8'))
        cls.windows = cls.f['windows']
        cls.props = {int(p['property_id'], 16): p for p in cls.f['properties']}
        cls.cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def raw(self, va, size):
        for w in self.windows.values():
            base = int(w['va'], 16)
            if base <= va and va + size <= base + w['size']:
                return bytes.fromhex(w['hex'])[va-base:va-base+size]
        self.fail(f'missing embedded bytes at {va:#x}, size {size}')

    def ins(self, va, mnemonic, operands):
        decoded = list(self.cs.disasm(self.raw(va, 4), va))
        self.assertEqual([(i.address, i.size, i.mnemonic, i.op_str) for i in decoded],
                         [(va, 4, mnemonic, operands)])

    def getter(self, va):
        # Decode the bounded ADRP/ADD/RET template, not a supplied RAM assertion.
        address = None
        for i in self.cs.disasm(self.raw(va, 20), va):
            if i.mnemonic == 'adrp':
                self.assertTrue(i.op_str.startswith('x0, #'))
                address = int(i.op_str.split('#')[1], 0)
            elif i.mnemonic == 'add':
                self.assertTrue(i.op_str.startswith('x0, x0, #'))
                fields = i.op_str.split('#')
                address += int(fields[1].split(',')[0], 0) << (int(fields[2], 0) if len(fields) == 3 else 0)
            elif i.mnemonic == 'ret':
                return address
            else:
                self.fail(f'unexpected getter instruction: {i.mnemonic} {i.op_str}')
        self.fail('getter lacks RET')

    def enums(self, ident):
        e, = self.props[ident]['enums']
        tag, _, _, count, table = struct.unpack('<5Q', self.raw(e['va'], 40))
        self.assertEqual(tag, (1 << 32) | ident)
        self.assertEqual((count, table), (len(e['rows']), e['table']))
        result = []
        for n, row in enumerate(e['rows']):
            value, _, ptr = struct.unpack('<IIQ', self.raw(table + 16*n, 16))
            text = self.raw(ptr, len(row['string']) + 1)
            self.assertEqual((value, ptr, text), (row['value'], row['string_va'], row['string'].encode() + b'\0'))
            result.append((value, text[:-1].decode()))
        return result

    def test_01_byte_digests_and_exact_disassembly(self):
        self.assertEqual(self.f['architecture'], 'AArch64 little-endian')
        self.assertEqual(hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
                         '1089853092a00899c9e34b168af0d2d24dbdb4f8a855290a2b74c6f168ac1d8d')
        self.assertEqual(len(self.windows), 290)
        seen = {}
        for w in self.windows.values():
            for offset, byte in enumerate(bytes.fromhex(w['hex'])):
                va = int(w['va'], 16) + offset
                self.assertEqual(seen.setdefault(va, byte), byte, f'conflicting overlap at {va:#x}')
        for key, w in self.windows.items():
            with self.subTest(va=key):
                b = bytes.fromhex(w['hex'])
                self.assertEqual(key, w['va'])
                self.assertEqual(len(b), w['size'])
                self.assertEqual(hashlib.sha256(b).hexdigest(), w['sha256'])
                self.assertIs(w['stock_equals_custom'], True)
                if w['kind'] == 'code':
                    ds = list(self.cs.disasm(b, int(key, 16)))
                    self.assertEqual(sum(i.size for i in ds), len(b))
                    self.assertEqual([[hex(i.address), i.mnemonic, i.op_str] for i in ds], w['instructions'])

    def test_02_census_exact_branch_targets_and_counts(self):
        for ident, expected in [('0x851', (0x28579bc, 32, 0, 0x28579d0, 34)),
                                ('0x852', (0x28579e4, 12, 1, 0x28579f8, 17))]:
            v, calls, tails, d, dcalls = expected
            for key, target, nb, nt in [('value_getter', v, calls, tails), ('descriptor_getter', d, dcalls, 0)]:
                record = self.f['census'][ident][key]
                self.assertEqual(int(record['va'], 16), target)
                self.assertEqual((record['bl_calls'], record['b_tail_branches'], record['total_direct_references']), (nb, nt, nb+nt))
                sites = record['sites']
                self.assertEqual(len({s['va'] for s in sites}), nb+nt)
                self.assertEqual(sum(s['kind']=='bl' for s in sites), nb)
                self.assertEqual(sum(s['kind']=='b' for s in sites), nt)
                for s in sites:
                    self.ins(int(s['va'], 16), s['kind'], f'#{target:#x}')

    def test_03_thirteen_roles_and_tail_not_call(self):
        expected = [0x1cfcec4, 0x1d41f20, 0x2a0c820, 0x2a0c83c, 0x2a0c868, 0x2ace288, 0x2d556b0, 0x2d5ac20, 0x2d7a96c, 0x2df3c90, 0x2e0cbac, 0x2e2b450, 0x2e41af0]
        rows = self.f['classifications']
        self.assertEqual([int(r['site_va'], 16) for r in rows], expected)
        self.assertEqual([r['kind'] for r in rows], ['bl']*2 + ['b'] + ['bl']*10)
        for r in rows:
            self.assertTrue(r['role'])
        self.ins(0x2a0c820, 'b', '#0x28579e4')
        self.assertIn('0x8081140', rows[4]['role'])
        for a,m,o in [(0x2a0c830,'adrp','x19, #0x805c000'), (0x2a0c834,'add','x19, x19, #0x7e8'),
                      (0x2a0c838,'add','x19, x19, #0x24, lsl #12'), (0x2a0c840,'ldr','w1, [x19, #0x958]'),
                      (0x2a0c844,'str','w1, [x0]'), (0x2a0c86c,'ldr','w1, [x0]'),
                      (0x2a0c870,'adrp','x0, #0x8081000'), (0x2a0c878,'str','w1, [x0, #0x140]')]:
            self.ins(a,m,o)
        self.assertEqual(0x805c000+0x7e8+(0x24<<12)+0x958,0x8081140)
        for a,offset in [(0x2d556b0,0x930),(0x2d5ac20,0x3c),(0x2d7a96c,0x1d34)]:
            self.ins(a+4,'ldr','w0, [x0]')
            self.ins(a+8,'str',f'w0, [x19, #{offset:#x}]')

    def test_04_getter_ram_and_tier_enums(self):
        self.assertEqual(self.getter(0x28579bc), 0x7b96cd0)
        self.assertEqual(self.getter(0x28579e4), 0x7b96cf8)
        self.assertEqual(self.enums(0x851), [(i, 'DRIVE_MODE_CONT_SHOOTING_OPTION_'+s) for i, s in enumerate(['HI_PLUS', 'HI', 'MID', 'LOW'])])
        self.assertEqual(self.enums(0x852), [(i, 'DRIVE_MODE_CONT_SHOOTING_LIMITED_OPTION_'+s) for i, s in enumerate(['HI', 'MID', 'LOW'])])

    def test_05_dependent_table_keys_and_pointers(self):
        for a, mode in [(0x52d17f0, 1), (0x52d18a0, 2)]:
            # The logical key is (property, mode); little-endian storage is mode then ID.
            self.assertEqual(struct.unpack('<II', self.raw(a, 8)), (mode, 0x595))
        self.assertEqual(struct.unpack('<QQ', self.raw(0x52d18b0, 16)), (0x1cfceac, 0x1d41efc))
        self.assertEqual([r['value'] for r in self.f['table_records']], [1, 2])
        self.assertIs(self.f['claims']['upstream_mode2_selector_proved'], False)

    def test_06_reader_setter_width_and_notification(self):
        self.ins(0x1cfcec4, 'bl', '#0x28579e4')
        self.ins(0x1cfcec8, 'ldr', 'w20, [x0]')
        for a, m, o in [(0x1d41f10,'mov','w19, w0'), (0x1d41f20,'bl','#0x28579e4'),
                        (0x1d41f28,'bl','#0x28579f8'), (0x1d41f44,'mov','x4, #4'),
                        (0x1d41f78,'str','w19, [x0]'), (0x1d41f8c,'mov','w0, #0x852'),
                        (0x1d41f90,'bl','#0x254ddd4')]:
            self.ins(a,m,o)

    def test_07_registry_metadata_and_unknown_bindings(self):
        for ident, p in self.props.items():
            tag, _, name = struct.unpack('<QQQ', self.raw(int(p['registration_va'],16),24))
            self.assertEqual(tag, ident << 32)
            self.assertEqual(self.raw(name,len(p['name'])+1),p['name'].encode()+b'\0')
            self.assertIs(p['cp_fed_confirmed'],False)
            if p['getter_va']:
                self.assertEqual(self.getter(int(p['getter_va'],16)),int(p['ram_va'],16))
        for ident in [0xc8,0xcf,0x11e,0x120,0x121,0x123,0x124]:
            self.assertIsNone(self.props[ident]['getter_va'])
            self.assertIsNone(self.props[ident]['ram_va'])
        self.assertIsNone(self.props[0x1467]['size'])

    def test_08_lens_status_metadata_and_widths(self):
        for ident, getter, ram, reg, suffixes, prefix in [
            (0x1466,0x28673f0,0x7bce3b8,0x5061318,['NA','NOT_SUPPORT','SUPPORT'],'LENS_IRIS_DRIVE_HIGH_SPEED_MODE_'),
            (0x22fc,0x287bc14,0x7c1c418,0x5077128,['START','ERROR','WARNING','INITIAL'],'INTERCHANGEABLE_LENS_INFORMATION_STATUS_')]:
            p = self.props[ident]
            self.assertEqual((p['getter_va'],p['ram_va'],p['registration_va'],p['size']), (hex(getter),hex(ram),hex(reg),4))
            self.assertEqual(self.getter(getter),ram)
            self.assertEqual(self.enums(ident),[(i,prefix+s) for i,s in enumerate(suffixes)])

        self.ins(0x2922294,'bl','#0x287bc14')
        self.ins(0x2922298,'ldr','w1, [x19, #0x78]')
        self.ins(0x292229c,'str','w1, [x0]')

    def test_09_local_iris_writer_not_cp_producer(self):
        for a,m,o in [(0x31bd3bc,'bl','#0x28673f0'),(0x31bd3d0,'ldr','w1, [x19, #0x8c]'),
                      (0x31bd3e8,'bl','#0x31bb4d8'),(0x31bb4dc,'mov','x4, #4'),
                      (0x31bb4ec,'mov','w20, w1'),(0x31bb528,'str','w20, [x0]')]:
            self.ins(a,m,o)
        self.assertIs(self.f['claims']['cp_ipc_1466_producer_proved'],False)

    def test_10_drive_limit_family_and_boolean_not_fps(self):
        family = [p for i,p in self.props.items() if 0x23ec<=i<=0x23f9]
        self.assertEqual([int(p['property_id'],16) for p in family],list(range(0x23ec,0x23fa)))
        self.assertEqual([p['name'] for p in family[:2]],['drive_mode_expanded_option_limit','drive_mode_expanded_option_switch'])
        self.assertTrue(all(p['name'].startswith('setting_drive_mode_limit_') for p in family[2:]))
        self.assertEqual(self.getter(0x287dad4),0x7c4ab18)
        self.assertEqual(self.props[0x23ed]['ram_va'],'0x7c4ab48')
        for i in range(0x23ee,0x23fa):
            self.assertEqual(self.enums(i),[(0,'DRIVE_MODE_NON_LIMITED'),(1,'DRIVE_MODE_LIMITED')])
        for a,m,o in [(0x1c92010,'bl','#0x287db4c'),(0x1c92014,'ldr','w0, [x0]'),(0x1c92018,'cmp','w0, #0'),(0x1c9201c,'cset','w0, eq')]:
            self.ins(a,m,o)
        self.assertIsNone(self.f['claims']['effective_measured_fps'])

    def test_11_downstream_dispatch_tables_and_tag(self):
        for a,m,o in [(0x261cd94,'bl','#0x28579bc'),(0x261cda0,'bl','#0x2551ef4'),
                      (0x261cdcc,'mov','w0, #0x595'),(0x261cdd0,'bl','#0x254ddd4'),
                      (0x261ce1c,'mov','w0, #0x3333'),(0x261ce40,'bl','#0x261cd04'),
                      (0x2551f14,'ldrb','w0, [x2, w0, uxtw]'),(0x2551f48,'ldrb','w0, [x0, w1, uxtw]')]:
            self.ins(a,m,o)
        for a,n,base,key in [(0x41f0704,13,0x2551f24,'mode_targets'),(0x41f0714,4,0x2551f58,'tier_targets')]:
            targets=[hex(base+4*x) for x in struct.unpack(f'<{n}b',self.raw(a,n))]
            self.assertEqual(targets,self.f['jump_table'][key])
        self.assertIs(self.f['claims']['cp_send_proved'],False)

    def test_12_electronic_shutter_four_tier_snapshot(self):
        for n,g in enumerate([0x2851984,0x28519ac,0x28519d4,0x28519fc]):
            a=0x248b210+n*12
            self.ins(a,'bl',f'#{g:#x}')
            self.ins(a+4,'ldr','w0, [x0]')
            self.ins(a+8,'str',f'w0, [x19, #{0x80+4*n:#x}]')

    def test_13_proximity_binding_false_positive_guard(self):
        self.ins(0x22ecbf0,'bl','#0x286c144')
        self.ins(0x2bab5e0,'bl','#0x285195c')
        self.ins(0x2bab5e8,'bl','#0x2851970')
        self.ins(0x2bab5f0,'mov','w0, #0x595')
        self.assertNotEqual(0x286c144,0x285195c)

    def test_14_provenance_open_residuals_and_anti_overclaims(self):
        p=self.f['provenance']
        self.assertEqual((p['range_count'],p['compared_bytes_with_overlaps']),(843,50558))
        self.assertEqual(p['stock_sha256'],'81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d')
        self.assertNotEqual(p['stock_sha256'],p['custom_sha256'])
        self.assertIn('NOT whole-binary equality',p['scope'])
        self.assertIn('not a new whole-text scan',p['census_scope'])
        self.assertEqual(self.f['status'],'FINALIZED_BOUNDED_OFFLINE_AUDIT_WITH_OPEN_RESIDUALS')
        self.assertEqual(self.f['claims'],dict(hardware_ready=False,cp_send_proved=False,lens_dependent_fps_clamp_proved=False,global_absence_proved=False,effective_measured_fps=None,upstream_mode2_selector_proved=False,indirect_consumers_exhaustive=False,cp_ipc_1466_producer_proved=False))
        residuals=' '.join(self.f['open_residuals']).lower()
        for marker in ['0x595','indirect','0x852','0x8c','0x1466','cp','clamp']:
            self.assertIn(marker,residuals)
        # Privacy checks apply only to this sanitized fixture, not historical files.
        text=FIXTURE.read_text(encoding='utf-8')
        for pattern in [r'(?i)[a-z]:[\\/]', r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])',r'(?i)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',r'-----BEGIN .*PRIVATE KEY-----']:
            self.assertNotRegex(text,pattern)
        self.assertNotIn('ssh-channel/',text)


if __name__ == '__main__':
    unittest.main()
