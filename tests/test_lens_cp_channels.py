"""Bounded stock-byte CP channel proofs. Offline only; no tmp evidence or devices.

Capstone decodes bytes, pyelftools resolves ELF coordinates/relocations, and
Unicorn interprets selected CP instructions in synthetic RAM (no host loading).
Missing stock files and dependency failures are errors, never skips.
"""
from pathlib import Path
import hashlib
import io
import itertools
import re
import struct
import sys
import unittest

from capstone import Cs, CS_ARCH_ARM, CS_ARCH_ARM64, CS_MODE_ARM, CS_MODE_THUMB
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import arm_const as a

ROOT = Path(__file__).resolve().parents[1]
STOCK = ROOT.parent / 'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev'
BASE, LIF, STACK, END = 0x108000, 0x2100000, 0x2080000, 0x100000
PINS = {
    'cp': ('nflasha8_unpacked/cpapp-b.bin', '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'),
    'ap': ('nflasha15_unpacked/bin/ulogio', '6bd5eb7a2df0c0edbc5cd7e9500d2a23bed624181090d4e68281f63100f24f0f'),
    'ko': ('nflasha15_unpacked/kmod/osal_ulogio.ko', '306196d12586e60253d9680a2844392fa5501140b9c042b3b53f885b0dd825c4'),
}


class VM:
    def __init__(self, raw):
        self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.u.mem_map(END, 0x2200000)
        self.u.mem_write(BASE, raw)
        self.reads, self.trace = [], []
        self.u.hook_add(UC_HOOK_MEM_READ, lambda u, access, addr, size, value, arg: self.reads.append((addr, size)))
        self.u.hook_add(UC_HOOK_CODE, lambda u, pc, size, arg: self.trace.append(pc))

    def word(self, addr, value):
        self.u.mem_write(addr, struct.pack('<I', value))

    def run(self, start, stop=END, **regs):
        self.reads.clear()
        self.trace.clear()
        self.u.reg_write(a.UC_ARM_REG_SP, STACK)
        self.u.reg_write(a.UC_ARM_REG_LR, END | 1)
        for reg, value in regs.items():
            self.u.reg_write(getattr(a, 'UC_ARM_REG_' + reg.upper()), value)
        self.u.emu_start(start | 1, stop, count=2000)
        if self.u.reg_read(a.UC_ARM_REG_PC) != stop:
            raise AssertionError('Instruction budget exhausted or unexpected path')
        return self.u.reg_read(a.UC_ARM_REG_R0)


class CPChannels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {}
        for key, (path, digest) in PINS.items():
            data = (STOCK / path).read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise AssertionError('Wrong pinned stock artifact: ' + key)
            cls.raw[key] = data
        cls.elf = {key: ELFFile(io.BytesIO(cls.raw[key])) for key in ('ap', 'ko')}
        cls.thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        cls.arm64 = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def instructions(self, key, lo, hi):
        if key == 'cp':
            data, base, decoder = self.raw[key], BASE, self.thumb
        else:
            section = self.elf[key].get_section_by_name('.text')
            data, base, decoder = section.data(), section['sh_addr'], self.arm64
        return {i.address: (i.mnemonic, i.op_str) for i in decoder.disasm(data[lo-base:hi-base], lo)}

    def ins(self, key, pc, mnemonic, operands):
        self.assertEqual(self.instructions(key, pc, pc+4)[pc], (mnemonic, operands))

    def reloc(self, pc, name, addend=0, kind=283):
        elf = self.elf['ko']
        matches = []
        for section in elf.iter_sections():
            if section['sh_type'] != 'SHT_RELA' or elf.get_section(section['sh_info']).name != '.text':
                continue
            symbols = elf.get_section(section['sh_link'])
            for row in section.iter_relocations():
                if row['r_offset'] == pc:
                    symbol = symbols.get_symbol(row['r_info_sym'])
                    matches.append((symbol.name, row['r_addend'], row['r_info_type'], symbol['st_shndx']))
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0][:3], (name, addend, kind))
        return matches[0][3]

    def plt(self, name):
        elf = self.elf['ap']
        section = elf.get_section_by_name('.rela.plt')
        symbols = elf.get_section(section['sh_link'])
        offsets = [elf.get_section_by_name('.plt')['sh_addr'] + 32 + 16*n
                   for n, row in enumerate(section.iter_relocations())
                   if symbols.get_symbol(row['r_info_sym']).name == name]
        self.assertEqual(len(offsets), 1)
        return offsets[0]

    def test_01_identity_and_coordinate_anchor(self):
        self.assertEqual(len(self.raw['cp']), 20872312)
        self.assertEqual(self.raw['cp'][0x4509E8-BASE:0x4509EA-BASE], bytes.fromhex('f0b5'))
        for key in ('ap', 'ko'):
            self.assertEqual(self.elf[key]['e_machine'], 'EM_AARCH64')
            self.assertEqual(self.elf[key].elfclass, 64)
        self.assertEqual(self.elf['ko']['e_type'], 'ET_REL')
        self.assertEqual(self.elf['ko'].get_section_by_name('.text')['sh_addr'], 0)

    def test_02_raw_command_bit_and_stock_mask(self):
        self.ins('cp', 0x450A3A, 'ldrb', 'r2, [r2, #1]')
        self.assertEqual(self.raw['cp'][0x450A79-BASE] & 2, 0)
        vm = VM(self.raw['cp'])
        vm.word(0x1AAF528, LIF)
        # Stop just before the classifier; then resume its explicit synthetic return.
        for poison, flagged in itertools.product((0, 2, 0xFD, 0xFF), (0, 1)):
            vm.u.mem_write(LIF+0x0A, bytes([poison]))
            vm.run(0x4509E8, 0x450A2E, r0=0x4A)
            self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_R4), 2)
            self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_R6), 73)
            vm.u.reg_write(a.UC_ARM_REG_R0, flagged)
            vm.reads.clear()
            vm.u.emu_start(0x450A33, END, count=200)
            self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_PC), END)
            self.assertIn((LIF+0x0A, 1), vm.reads)
            self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_R0), 0 if flagged else bool(poison & 2))

    def test_03_pointer_identity_and_serialization(self):
        self.assertEqual(self.raw['cp'][0x6554EC-BASE:0x6554F0-BASE].hex(), '1eff2fe1')
        for pc, op, args in [(0x4581EE,'movw','r0, #0xf2fc'), (0x4581FC,'movt','r0, #0x1aa'),
                             (0x458204,'ldr','r0, [r0]'), (0x458238,'blx','#0x6554ec')]:
            self.ins('cp', pc, op, args)
        for pc, args in [(0x458248,'r4, [r5, #0x18]'), (0x45824A,'r0, [r5, #0x19]'),
                         (0x45824E,'r0, [r5, #0x1a]'), (0x458252,'r0, [r5, #0x1b]')]:
            self.ins('cp', pc, 'strb', args)
        vm = VM(self.raw['cp'])
        for pointer in (0, LIF, 0x12345678):
            vm.run(0x458238, 0x458254, r0=pointer)
            self.assertEqual(bytes(vm.u.mem_read(0x1BD12AB,4)), struct.pack('<I',pointer))
            self.assertEqual(vm.reads, [])
        self.assertEqual(vm.run(0xB2FA4A), 0x1BD1293)

    def test_04_incoming_pointer_killed_before_call(self):
        self.ins('cp', 0xB2A3B2, 'b.w', '#0xada368')
        self.ins('cp', 0xADA36C, 'movw', 'r0, #0xb074')
        vm = VM(self.raw['cp'])
        vm.word(0x1A9B074, 0x1234)
        vm.word(0x1A9B070, 0x5678)
        for incoming in (0, LIF, 0xDEADBEEF):
            self.assertEqual(vm.run(0xB2A3B2, 0xADA380, r0=incoming), 0x5678)
            self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_R1), 0x1234)
            self.assertEqual(vm.reads, [(0x1A9B074,4),(0x1A9B070,4)])

    def test_05_scalar_chain_poisoned_raw_byte(self):
        self.ins('cp', 0xB2C4D6, 'bl', '#0xb2a416')
        self.ins('cp', 0xB2A41A, 'b.w', '#0xada9ce')
        vm = VM(self.raw['cp'])
        for bit9, bit10, state, poison in itertools.product((0,1),(0,1),(0,1,0xFF),(0,2,0xFD,0xFF)):
            vm.u.mem_write(LIF, bytes([0xA5])*0x200)
            vm.u.mem_write(LIF+0x0A, bytes([poison]))
            vm.u.mem_write(LIF+0x22, struct.pack('<H',bit9*0x200+bit10*0x400))
            vm.u.mem_write(0x14BA650, bytes([state]))
            self.assertEqual(vm.run(0xB2C4B8, r0=LIF), 2 if bit10 and state else bit9)
            lens_reads = [(addr,size) for addr,size in vm.reads if LIF <= addr < LIF+0x200]
            self.assertTrue(lens_reads)
            self.assertTrue(all(addr in (LIF+0x22,LIF+0x23) and size==1 for addr,size in lens_reads))
            self.assertEqual((0x14BA650,1) in vm.reads, bool(bit10))
            self.assertTrue(all(addr in (LIF+0x22,LIF+0x23,0x14BA650) or STACK-0x100 <= addr < STACK
                                for addr,size in vm.reads))
            self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_SP), STACK)

    def test_06_outbound_copy_range(self):
        self.ins('cp', 0xB2E5E2, 'blx', '#0x6750c0')
        vm = VM(self.raw['cp'])
        vm.word(0x1AAF528, LIF)
        vm.run(0xB2E5D6, 0xB2E5E2, r6=0x1AAF528, r4=0x2140000)
        self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_R1), LIF+0x17B)
        self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_R2), 0x40)
        self.assertGreater(LIF+0x17B, LIF+32)

    def test_07_nearby_fixed_table_is_not_lif(self):
        self.ins('cp', 0xB2C444, 'bl', '#0xb27298')
        self.ins('cp', 0xB2C458, 'blx', '#0x6750c0')
        vm = VM(self.raw['cp'])
        pointers = set()
        for selector in (1,2,3,4):
            source = vm.run(0xB27298, r0=selector)
            pointers.add(source)
            self.assertIn(source, (0x1233F18,0x1233F38))
            vm.run(0xB2C448, 0xB2C458, r0=source)
            self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_R0), STACK+5)
            self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_R1), source)
            self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_R2), 32)
        self.assertEqual(pointers, {0x1233F18,0x1233F38})

    def test_08_ap_memread_uses_dev_mem_and_mmap(self):
        self.ins('ap',0x4031CC,'adrp','x0, #0x404000')
        self.ins('ap',0x4031D4,'add','x0, x0, #0xbaf')
        elf = self.elf['ap']
        matches = [seg for seg in elf.iter_segments() if seg['p_type']=='PT_LOAD'
                   and seg['p_vaddr'] <= 0x404BAF < seg['p_vaddr']+seg['p_filesz']]
        self.assertEqual(len(matches),1)
        offset = matches[0]['p_offset']+0x404BAF-matches[0]['p_vaddr']
        self.assertEqual(self.raw['ap'][offset:offset+9], b'/dev/mem\0')
        self.ins('ap',0x4031E0,'bl',f'#{self.plt("open"):#x}')
        self.ins('ap',0x4031FC,'mov','w3, #1')
        self.ins('ap',0x40320C,'mov','w2, w3')
        self.ins('ap',0x403218,'bl',f'#{self.plt("mmap"):#x}')

    def test_09_ap_primary_message_and_dump_caller(self):
        self.ins('ap',0x402BD0,'mov','w0, #0x84a')
        self.ins('ap',0x402BD4,'movk','w0, #0x808f, lsl #16')
        self.ins('ap',0x402B98,'mov','w2, #0x18')
        self.ins('ap',0x402BE8,'bl',f'#{self.plt("osal_snd_sync_msg"):#x}')
        # Decode the exact symbol range, not a linear sweep through literal pools.
        symbols = self.elf['ap'].get_section_by_name('.symtab')
        dump = next(s for s in symbols.iter_symbols() if s.name=='ulogio_cmd_alog')
        code = self.instructions('ap',dump['st_value'],dump['st_value']+dump['st_size'])
        self.assertIn(('bl','#0x402b6c'), code.values())
        self.assertIn(('bl','#0x403114'), code.values())
        # Returned address at fp+0xc0 and size at fp+0x7c become memread args.
        for pc, op, args in [(0x403800,'add','x2, x29, #0x7c'),
                             (0x403804,'add','x1, x29, #0xc0'),
                             (0x40380C,'bl','#0x402b6c'),
                             (0x403AF4,'ldr','x1, [x29, #0xc0]'),
                             (0x403AFC,'stp','x0, x1, [x29, #0xe8]'),
                             (0x403B00,'ldr','w1, [x29, #0x7c]'),
                             (0x403B04,'str','x1, [x29, #0xf8]'),
                             (0x403B08,'add','x1, x29, #0xe8'),
                             (0x403B0C,'bl','#0x403114')]:
            self.ins('ap',pc,op,args)

    def test_10_kernel_callback_relocation(self):
        self.reloc(0x5A84, 'osal_reg_sync_msg_queue_cb')
        section = self.reloc(0x5AB8, '', 0x55C8, 257)
        self.assertEqual(self.elf['ko'].get_section(section).name,'.text')
        self.ins('ko',0x5A7C,'ldr','x2, #0x5ab8')
        self.assertNotEqual(0x55C8,0x8F0)
        self.ins('ko',0x5A64,'mov','w0, #0x84a')
        self.ins('ko',0x5A6C,'movk','w0, #0x808f, lsl #16')

    def test_11_kernel_secondary_request_and_dma(self):
        self.ins('ko',0x5648,'mov','w0, #0x84b')
        self.ins('ko',0x564C,'movk','w0, #0x908f, lsl #16')
        self.assertNotEqual(0x908F084B,0x808F084A)
        self.ins('ko',0x5650,'strb','w19, [x1]')
        self.ins('ko',0x56A4,'mov','w0, #0x6e')
        self.ins('ko',0x56B0,'movk','w0, #0xfa, lsl #16')
        self.ins('ko',0x56AC,'mov','w2, #8')
        self.ins('ko',0x5704,'mov','w2, #2')
        for pc,name in [(0x5638,'osal_valloc_msg_wait'),(0x5664,'osal_snd_sync_msg'),
                        (0x5698,'osal_free_msg'),(0x56B4,'ulogio_read_backup'),
                        (0x56E8,'arch_phys_to_va'),(0x5708,'__udif_cache_ctrl'),(0x5710,'pcidma_transfer_async')]:
            self.reloc(pc,name)
            self.ins('ko',pc,'bl',f'#{pc:#x}')
        for pc,args in [(0x57A4,'w1, [x21, #1]'),(0x57A8,'x0, [x21, #8]'),(0x57AC,'w23, [x21, #0x10]')]:
            self.ins('ko',pc,'strb' if pc==0x57A4 else 'str',args)

    def test_12_document_hygiene_and_builder_guard(self):
        sys.path.insert(0,str(ROOT))
        import build_a9m3_lens_unlock as builder
        source = (ROOT/'build_a9m3_lens_unlock.py').read_text(encoding='utf-8')
        self.assertRegex(source, r'"hardware_ready"\s*:\s*False')
        self.assertEqual(builder.apply_patches(self.raw['cp']), self.raw['cp'])
        self.assertEqual(builder.PROFILE,'experimental-id-cadence-only')
        patched = builder.apply_patches(self.raw['cp'],builder.PROFILE,acknowledge_experimental=True)
        self.assertEqual([i+BASE for i,(x,y) in enumerate(zip(self.raw['cp'],patched)) if x!=y], [0xB2FC9D])
        with self.assertRaises(ValueError):
            builder.apply_patches(self.raw['cp'],builder.PROFILE)
        doc = (ROOT/'docs/lens-burst-unlock/04-cp-observation-channels.md').read_text(encoding='utf-8')
        self.assertNotRegex(doc, r'(?i)[a-z]:[\\/]|/(?:home|Users)/|-----BEGIN .*PRIVATE KEY|ssh\s+\S+|\b(?:\d{1,3}\.){3}\d{1,3}\b')
        for fact in ('partial_closure_with_explicit_residuals','confirmed_read_only_raw_lif_channel=false',
                     'global_absence_proven=false','passive_read_only=false','Live `ulogio` invocation is NOT recommended.'):
            self.assertIn(fact,doc)
        self.assertNotRegex(doc,r'(?im)^\s*(?:\$|sudo|ssh)\s+.*ulogio')


if __name__ == '__main__':
    unittest.main(verbosity=2)
