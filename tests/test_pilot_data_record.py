"""Offline DATA record tests using the host backend and a private Cortex-R5 fixture."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import (UC_CPU_ARM_CORTEX_R5, UC_ARM_REG_LR, UC_ARM_REG_PC,
                               UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                               UC_ARM_REG_SP)

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'tests/pilot_data_record'
sys.path.insert(0, str(ROOT))
import build_a9m3_pilot as pack

ZIG = [sys.executable, '-B', '-m', 'ziglang']
CC = [*ZIG, 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-Os', '-g0', '-UNDEBUG']
COMMITTED, STALE, CORRUPT, EXHAUSTED = range(4)
SIZE = 4096


class TestDataRecord(unittest.TestCase):
    def setUp(self):
        pack.BUILD.mkdir(exist_ok=True)
        folder = tempfile.TemporaryDirectory(dir=pack.BUILD)
        self.addCleanup(folder.cleanup)
        self.out = Path(folder.name)
        self.env = dict(os.environ, TMP=folder.name, TEMP=folder.name, TMPDIR=folder.name,
                        ZIG_GLOBAL_CACHE_DIR=str(pack.BUILD / 'zig-cache'),
                        ZIG_LOCAL_CACHE_DIR=str(pack.BUILD / 'zig-local'))

    def invoke(self, *args):
        subprocess.run(args, cwd=self.out, env=self.env, check=True, timeout=120)

    def test_host_staged_updates(self):
        exe = self.out / ('test.exe' if os.name == 'nt' else 'test')
        self.invoke(*CC, '-DPILOT_A9M3_OFFLINE', '-I', ROOT / 'sdk', '-I', pack.NATIVE,
                    pack.NATIVE / 'a9m3/offline.c', FIXTURE / 'record.c', FIXTURE / 'data_test.c',
                    *([] if os.name == 'nt' else ['-pthread', '-ldl']), '-o', exe)
        self.invoke(exe)

    def test_thumb_publication(self):
        # Synthetic coordinates, separated by unmapped pages.
        text, slot, src, stack = 0x10000, 0x30000, 0x50000, 0x70000
        end = text + 0xff0
        for name in ('record', 'r5_test'):
            self.invoke(*CC, *pack.THUMB, '-c', FIXTURE / f'{name}.c', '-o', f'{name}.o')
        self.invoke(*ZIG, 'ld.lld', '-m', 'armelf', f'-Ttext={text:#x}', '-e', 'replace_record',
                    'record.o', 'r5_test.o', '-o', 'test.elf')
        with (self.out / 'test.elf').open('rb') as stream:
            image = ELFFile(stream)
            self.assertEqual(image['e_machine'], 'EM_ARM')
            entry = image['e_entry']
            self.assertTrue(entry & 1)
            section = image.get_section_by_name('.text')
            self.assertEqual(section['sh_addr'], text)
            code = section.data()
            self.assertLess(len(code), end - text)

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_R5)
        for base, pages in ((text, 1), (slot, 3), (src, 1), (stack, 1)):
            uc.mem_map(base, SIZE * pages)
        uc.mem_write(text, code)
        uc.mem_protect(text, SIZE, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_protect(src, SIZE, UC_PROT_READ)
        guard = b'\xa7' * (SIZE - 4)
        guard_start = slot + 4 + 2 * SIZE
        uc.mem_write(guard_start, guard)
        zero = bytes(SIZE)
        data = bytes((i * 37 + 9) & 255 for i in range(SIZE))

        def state():
            generation, = struct.unpack('<I', uc.mem_read(slot, 4))
            active = slot + 4 + SIZE * (generation & 1)
            return generation, bytes(uc.mem_read(active, SIZE))

        def call(expected, value, status, after, wrong_crc=False, interrupt=False):
            uc.mem_write(src, value)
            crc = zlib.crc32(value) ^ int(wrong_crc)
            for reg, x in ((UC_ARM_REG_R0, slot), (UC_ARM_REG_R1, expected), (UC_ARM_REG_R2, crc),
                           (UC_ARM_REG_R3, src), (UC_ARM_REG_SP, stack + SIZE), (UC_ARM_REG_LR, end | 1)):
                uc.reg_write(reg, x)
            uc.emu_start(entry, end, count=500 if interrupt else 1500000)
            if interrupt:
                self.assertNotEqual(uc.reg_read(UC_ARM_REG_PC), end)
                stage = bytes(uc.mem_read(slot + 4 + SIZE * ((expected + 1) & 1), SIZE))
                self.assertNotIn(stage, (value, zero), 'expected a partially filled staging record')
            else:
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), status)
            self.assertEqual(state(), after)
            self.assertEqual(uc.mem_read(src, SIZE), value)
            self.assertEqual(uc.mem_read(guard_start, len(guard)), guard)

        call(0, data, None, (0, zero), interrupt=True)
        call(0, data, CORRUPT, (0, zero), wrong_crc=True)
        call(0, data, COMMITTED, (1, data))
        call(0, zero, STALE, (1, data))
        call(1, data, COMMITTED, (1, data))
        call(1, data, CORRUPT, (1, data), wrong_crc=True)
        call(1, zero, COMMITTED, (2, zero))
        uc.mem_write(slot, struct.pack('<I', 0xffffffff))
        call(0xffffffff, zero, EXHAUSTED, state())


if __name__ == '__main__':
    unittest.main()
