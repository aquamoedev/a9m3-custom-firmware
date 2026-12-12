"""Exercise the memory fixture on the host; compile release objects for AP and CP."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'build'
NATIVE = ROOT / 'native/pilot'
SOURCES = [NATIVE / f'pilot_{name}.c' for name in ('api', 'memory', 'cp_mem', 'frame')]


class TestRuntime(unittest.TestCase):
    def setUp(self):
        BUILD.mkdir(exist_ok=True)
        folder = tempfile.TemporaryDirectory(dir=BUILD)
        self.addCleanup(folder.cleanup)
        self.out = Path(folder.name)
        self.env = dict(os.environ, TMP=folder.name, TEMP=folder.name, TMPDIR=folder.name,
                        ZIG_GLOBAL_CACHE_DIR=str(BUILD / 'zig-cache'),
                        ZIG_LOCAL_CACHE_DIR=str(BUILD / 'zig-local'))

    def compile(self, *args):
        subprocess.run([sys.executable, '-m', 'ziglang', 'cc', '-std=c11', '-Wall', '-Wextra',
                        '-Werror', '-I', ROOT / 'sdk', '-I', NATIVE, *args],
                       cwd=self.out, env=self.env, check=True)

    def object_check(self, source, machine, *flags):
        obj = self.out / source.with_suffix('.o').name
        self.compile(*flags, '-c', source, '-o', obj)
        with obj.open('rb') as f:
            elf = ELFFile(f)
            self.assertEqual(elf['e_type'], 'ET_REL')
            self.assertEqual(elf['e_machine'], machine)

    def test_host_runtime(self):
        exe = self.out / ('runtime.exe' if os.name == 'nt' else 'runtime')
        threads = [] if os.name == 'nt' else ['-pthread']
        self.compile('-DPILOT_TESTING', *threads, *SOURCES, ROOT / 'tests/pilot_runtime_test.c',
                     '-o', exe)
        subprocess.run([exe], cwd=self.out, check=True, timeout=30)

    def test_a9m3_policy(self):
        exe = self.out / ('policy.exe' if os.name == 'nt' else 'policy')
        threads = [] if os.name == 'nt' else ['-pthread']
        self.compile('-UNDEBUG', *threads, NATIVE / 'a9m3/cp.c', ROOT / 'tests/pilot_a9m3_test.c',
                     '-o', exe)
        subprocess.run([exe], cwd=self.out, check=True, timeout=30)

    def test_ap_objects(self):
        for source in [*SOURCES, *sorted((NATIVE / 'a9m3').glob('*.c'))]:
            with self.subTest(source=source.name):
                self.object_check(source, 'EM_AARCH64', '-target', 'aarch64-linux-musl', '-fPIC')

    def test_static_camera_binaries(self):
        # Cross-link only. No camera access or probe execution in the host suite.
        targets = {
            'runtime': ['-pthread', '-DPILOT_TESTING', *SOURCES, ROOT / 'tests/pilot_runtime_test.c'],
            'appfw': [NATIVE / 'probes/a9m3_appfw_ro.c'],
            'pilot-ro': ['-pthread', '-DPILOT_A9M3_TEST', *sorted((NATIVE / 'a9m3').glob('*.c')),
                         NATIVE / 'probes/a9m3_pilot_ro.c'],
            'cp': ['-fno-builtin-memcmp', NATIVE / 'probes/a9m3_cp_ro.c'],
        }
        for name, args in targets.items():
            with self.subTest(name=name):
                exe = self.out / name
                self.compile('-target', 'aarch64-linux-musl', '-static', '-Os', '-UNDEBUG',
                             '-g0', *args, '-o', exe)
                with exe.open('rb') as f:
                    elf = ELFFile(f)
                    self.assertEqual(elf['e_machine'], 'EM_AARCH64')
                    self.assertEqual(elf['e_type'], 'ET_EXEC')
                    self.assertFalse(any(p['p_type'] in ('PT_INTERP', 'PT_DYNAMIC')
                                         for p in elf.iter_segments()))

    def test_cp_decoder(self):
        self.object_check(NATIVE / 'pilot_frame.c', 'EM_ARM', '-target', 'thumb-freestanding-eabi',
                          '-mcpu=' + 'cortex_r5', '-ffreestanding', '-fno-builtin', '-fno-stack-protector')


if __name__ == '__main__':
    unittest.main()
