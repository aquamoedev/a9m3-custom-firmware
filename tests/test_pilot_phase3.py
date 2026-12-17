"""Package verification, native backend and linked Cortex-R5 dispatcher. Offline only."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                               UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_R5)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build_a9m3_pilot as pack

MQ, STATUS, HANDLER, CODE = 0x90030001, 0x601000, 0x600000, 0x700000


def frame(addr, payload=b'ab', seq=12):
    return struct.pack('<4BIIH', 0x7e, 4, 0, 0, seq, addr, len(payload)) + payload


class TestPhase3(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pack.BUILD.mkdir(exist_ok=True)
        folder = tempfile.TemporaryDirectory(dir=pack.BUILD)
        cls.addClassCleanup(folder.cleanup)
        cls.out = Path(folder.name)
        cls.env = dict(os.environ, TMP=folder.name, TEMP=folder.name, TMPDIR=folder.name,
                       ZIG_GLOBAL_CACHE_DIR=str(pack.BUILD / 'zig-cache'),
                       ZIG_LOCAL_CACHE_DIR=str(pack.BUILD / 'zig-local'))
        cls.invoke(sys.executable, '-B', ROOT / 'build_a9m3_pilot.py', '--out', cls.out)
        (cls.out / 'offline.ld').write_text('''ENTRY(a9m3_uipc_v4)
SECTIONS {
  . = 0x600000;
  .text : { *(.text*) *(.rodata*) }
  .ARM.exidx : { *(.ARM.exidx*) }
  ASSERT(. <= 0x601000, "handler overlaps status")
}''')
        cls.invoke(sys.executable, '-m', 'ziglang', 'ld.lld', '-m', 'armelf', '-T', 'offline.ld',
                   pack.CP, '-o', 'linked.elf')
        with (cls.out / 'linked.elf').open('rb') as f:
            elf = ELFFile(f)
            cls.entry = elf['e_entry']
            cls.text = elf.get_section_by_name('.text').data()

    @classmethod
    def invoke(cls, *args):
        subprocess.run(args, cwd=cls.out, env=cls.env, timeout=180, check=True)

    def test_manifest(self):
        files = json.loads((self.out / 'manifest.json').read_text())['files']
        self.assertEqual(set(files), {*pack.STATIC, pack.LIB, pack.CP, 'pilot-fixture.so', 'pilot-dlopen'})
        for name, info in files.items():
            path = self.out / name
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), info['sha256'])
            self.assertEqual(pack.inspect(path), info)
        self.assertEqual(files[pack.LIB]['exports'], ['pilot_a9m3_close', 'pilot_a9m3_open'])
        self.assertEqual(files[pack.LIB]['type'], 'ET_DYN')
        self.assertFalse(files[pack.LIB]['textrel'])
        with (self.out / pack.LIB).open('rb') as stream:
            symbols = ELFFile(stream).get_section_by_name('.dynsym')
            undefined = sorted(s.name for s in symbols.iter_symbols() if s.name and s['st_shndx'] == 'SHN_UNDEF')
        self.assertTrue(undefined)
        self.assertEqual(files[pack.LIB]['imports'], sorted(f'{s}@GLIBC_2.17' for s in undefined))
        self.assertEqual(files[pack.LIB]['needed'], ['libc.so.6', 'libdl.so.2', 'libpthread.so.0'])
        self.assertEqual(files['pilot-fixture.so']['loads'], 4)
        self.assertEqual(files[pack.CP]['machine'], 'EM_ARM')
        self.assertEqual(self.entry, HANDLER | 1)

    def setUp(self):
        uc = self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_R5)
        uc.mem_map(0x128000, 0xccc000 - 0x128000)
        uc.mem_write(HANDLER, self.text)
        uc.mem_protect(HANDLER, 4096, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_map(0x2000000, 0x5000)
        uc.mem_write(0x2000000, struct.pack('<4I', 0x128000, 0x128000, 0xccb8f0-0x128000, STATUS))

    def dispatch(self, msg, rc, mq=MQ):
        uc = self.uc
        before = uc.mem_read(STATUS, 16)
        uc.mem_write(0x2001000, msg)
        for reg, value in ((UC_ARM_REG_R0, 0x2000000), (UC_ARM_REG_R1, mq),
                           (UC_ARM_REG_R2, 0x2001000), (UC_ARM_REG_R3, len(msg)),
                           (UC_ARM_REG_SP, 0x2004000), (UC_ARM_REG_LR, 0x2004001)):
            uc.reg_write(reg, value)
        uc.emu_start(self.entry, 0x2004000, count=150000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x2004000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), rc & 0xffffffff)
        self.assertEqual(uc.mem_read(0x2001000, len(msg)), msg)
        after = uc.mem_read(STATUS, 16)
        if rc == -1:
            self.assertEqual(before, after)
        else:
            seq = int.from_bytes(msg[4:8], 'little') if len(msg) >= 8 else 0
            addr = int.from_bytes(msg[8:12], 'little') if len(msg) >= 14 else 0
            self.assertEqual(struct.unpack('<4I', after), (0x50544348, seq, rc, addr))

    def test_gate_to_thumb(self):
        cc = [sys.executable, '-m', 'ziglang', 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
              '-UNDEBUG', '-DPILOT_A9M3_OFFLINE', '-I', ROOT / 'sdk', '-I', pack.NATIVE]
        cp = pack.NATIVE / 'cp/a9m3_uipc_v4.c'
        exe = self.out / ('gate.exe' if os.name == 'nt' else 'gate')
        self.invoke(*cc, pack.NATIVE / 'a9m3/offline.c', ROOT / 'tests/pilot_offline_test.c',
                    *([cp] if os.name == 'nt' else ['-pthread', '-ldl']), '-o', exe)
        if os.name != 'nt':
            for flags in (['-DOMIT_FREE'], []):
                self.invoke(*cc, '-shared', '-fPIC', *flags, ROOT / 'tests/pilot_mock_osal.c', cp,
                            '-o', 'libosal_uipc.so')
                if flags:
                    self.invoke(exe)
        self.invoke(exe, 'frames.bin')
        raw = (self.out / 'frames.bin').read_bytes()
        self.assertEqual(len(raw), 2 * 2062)
        for idx, byte in enumerate((0x55, 0xaa)):
            msg = raw[idx*2062:(idx+1)*2062]
            self.assertEqual(msg, frame(CODE+idx*2048, bytes([byte])*2048, idx+1))
            self.dispatch(msg, 0)
        self.assertEqual(self.uc.mem_read(CODE,4096), b'\x55'*2048 + b'\xaa'*2048)

    def test_exclusions_and_passthrough(self):
        self.dispatch(frame(0xccb8ee), 0)
        self.assertEqual(self.uc.mem_read(0xccb8ee,2), b'ab')
        for a in (0x108000, 0x108f20, 0x10a000, 0x112000, 0x127fff, 0x244fff, 0x245000,
                  0x2b7000, 0x384000, 0x387000, 0x38e000, 0x482000, 0x483000, HANDLER-1,
                  HANDLER, STATUS, 0x670000, 0x7ab000, 0x95c000, 0xb6e000, 0xb70000,
                  0xccb8ef, 0xccc000, 0xd006a4, 0x1151000, 0x1374000, 0x14b1000,
                  0x1c40000, 0xd0220000, 0xffffffff):
            with self.subTest(address=hex(a)):
                self.dispatch(frame(a), 3)
        self.assertEqual(self.uc.mem_read(0xccb8ee,2), b'ab')
        self.dispatch(b'\x00\x01\xf0\x41'+bytes(28), -1)
        self.dispatch(b'\x7e\x04\xf0\x41'+bytes(28), -1)
        self.dispatch(frame(CODE), -1, MQ+1)
        self.dispatch(frame(CODE, seq=0), 6)
        self.dispatch(b'\x7e\x03'+frame(CODE)[2:], 2)
        self.dispatch(b'\x7e\x04\x01'+frame(CODE)[3:], 2)
        for bad in (b'\x7e', frame(CODE,b''), frame(CODE)[:-1], frame(CODE)+b'z',
                    frame(CODE,bytes(2049))):
            self.dispatch(bad, 1)
        self.assertEqual(self.uc.mem_read(CODE,4096), bytes(4096))
