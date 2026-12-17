"""Compile the 64-bit module ABI, run the host guard checks, inspect model tags."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'build'
REFERENCE = ROOT.parent / 'Pilot-a7c2/patch'


class TestSDK(unittest.TestCase):
    def setUp(self):
        BUILD.mkdir(exist_ok=True)
        folder = tempfile.TemporaryDirectory(dir=BUILD)
        self.addCleanup(folder.cleanup)
        self.out = Path(folder.name)

    def compile(self, headers, *args):
        env = dict(os.environ, TMP=str(self.out), TEMP=str(self.out), TMPDIR=str(self.out),
                   ZIG_GLOBAL_CACHE_DIR=str(BUILD / 'zig-cache'),
                   ZIG_LOCAL_CACHE_DIR=str(BUILD / 'zig-local'))
        subprocess.run([sys.executable, '-m', 'ziglang', 'cc', '-std=c11', '-Wall', '-Wextra',
                        '-Werror', '-I', str(headers), str(ROOT / 'tests/pilot_sdk_contract.c'),
                        *args], env=env, check=True)

    def target(self, headers, tag, *flags):
        obj = self.out / 'contract.o'
        self.compile(headers, '-target', 'aarch64-linux-musl', '-fPIC', '-c', '-o', str(obj), *flags)
        with obj.open('rb') as f:
            elf = ELFFile(f)
            self.assertEqual(elf['e_machine'], 'EM_AARCH64')
            symbols = elf.get_section_by_name('.symtab')
            names = [s.name for s in symbols.iter_symbols() if s.name.startswith('pilot_module_model_')]
            self.assertEqual(names, [f'pilot_module_model_{tag}'])

    def test_local_target(self):
        self.target(ROOT / 'sdk', 'a9m3')

    @unittest.skipUnless((REFERENCE / 'pilot.h').is_file(), 'external reference checkout unavailable')
    def test_reference_layout(self):
        self.target(REFERENCE, 'a7c2', '-DPILOT_MODEL_A7C2', '-DPILOT_REFERENCE_LAYOUT_ONLY')

    def test_host_guards(self):
        exe = self.out / ('contract.exe' if os.name == 'nt' else 'contract')
        self.compile(ROOT / 'sdk', '-o', str(exe))
        subprocess.run([str(exe)], check=True)


if __name__ == '__main__':
    unittest.main()
