"""Exercise CC1 bank materialization and the actual CP expansion in Unicorn."""
import ctypes
from fractions import Fraction
from pathlib import Path
import struct
import tempfile
import unittest
from zlib import crc32

from unicorn import UC_HOOK_MEM_WRITE

from test_a9clut_cp_unicorn import CpUnicornHarness, build_cp_elf, compile_p3_envelope_host, inspect_elf, m1


BRANCHES = {"photo": (128, 7), "live": (4772, 1)}
GAMMA_OFF = 624
WORDS = struct.Struct("<24h")
LOW, HIGH = -32768, 32767
STRENGTHS = range(10, 101, 10)
BAD_ARG, FORMAT = -1, -6


def refresh_crc(envelope):
    # Keep the envelope structurally valid, even when testing malformed CC1.
    struct.pack_into("<I", envelope, 104, crc32(envelope[128:]))
    struct.pack_into("<I", envelope, 108, crc32(envelope[:108]))


def set_cc1(envelope, branch, values):
    WORDS.pack_into(envelope, BRANCHES[branch][0], *values)
    refresh_crc(envelope)


def nearest(value, lo=LOW, hi=HIGH):
    # Enumerate the nearest feasible choices, preferring away from zero on ties.
    candidates = {value.__floor__(), value.__ceil__()}
    return min((n for n in candidates if lo <= n <= hi),
               key=lambda n: (abs(value - n), -abs(n)))


def cc1_oracle(reference, authored, strength):
    exact = [Fraction(a * (100 - strength) + b * strength, 100)
             for a, b in zip(reference, authored, strict=True)]
    mixed = [nearest(y) for y in exact[:8]]
    for j, y in enumerate(exact[8:]):
        b = mixed[j % 8]
        mixed.append(nearest(y, max(LOW, LOW - b), min(HIGH, HIGH - b)))
    return mixed


class CC1StrengthBounds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as td:
            cls.vm = CpUnicornHarness(*inspect_elf(build_cp_elf(Path(td))), synthetic_gamma=True)
        cls.env = compile_p3_envelope_host(m1.make_valid_look(with_grid=True))
        cls.env_addr, cls.base_addr, cls.out_addr, cls.expand_addr = (
            cls.vm.SCRATCH + off for off in (0x1000, 0x4000, 0x6000, 0x9000))

    def fixture(self):
        env = bytearray(self.env)
        base = m1.StBaseline()
        cases = [
            ((16000, 16767, 16767), (16005, 16762, 16762)),
            ((-16000, -16768, -16768), (-16005, -16763, -16763)),
            ((100, -10, 20), (105, -15, 25)),
            ((16000, 16767, 10), (16005, 16762, 15)),
            ((16000, 16767, 0), (16001, 16766, 0)),
            ((HIGH, 0, LOW), (HIGH, 0, LOW)),
            ((LOW, HIGH, 0), (LOW, HIGH, 0)),
        ]
        for branch, (off, count) in BRANCHES.items():
            ref = getattr(base, branch + "_cc1")
            authored = list(WORDS.unpack_from(env, off))
            ref[:] = authored
            for i, (weak, strong) in enumerate(cases if branch == "photo" else reversed(cases)):
                for row, (a, b) in enumerate(zip(weak, strong, strict=True)):
                    ref[8*row + i] = a
                    authored[8*row + i] = b
            set_cc1(env, branch, authored)
            ys = getattr(base, branch + "_gamma_y")
            divisions = getattr(base, branch + "_divisions")
            for c in range(count):
                start = off + GAMMA_OFF + 572*c
                y = struct.unpack_from("<129I", env, start)
                div = env[start + 516:start + 528]
                base.gamma_input_bounds[c if branch == "photo" else 7][:] = struct.unpack_from("<II", env, start + 0x220)
                if branch == "photo":
                    ys[c][:], divisions[c][:] = y, div
                else:
                    ys[:], divisions[:] = y, div
        # Zeroed synthetic Block13 terms are valid throughout the D range.
        return env, base

    def materialize(self, env, base, strength, expected=0):
        mu = self.vm.mu
        size = ctypes.sizeof(m1.BankPayload)
        before = b"\xa5" * size
        mu.mem_write(self.env_addr, bytes(env))
        if base is not None:
            mu.mem_write(self.base_addr, bytes(base))
        mu.mem_write(self.out_addr, before)
        if expected:
            def reject_write(_vm, _access, address, n, _value, _data):
                self.fail(f"Rejected call wrote {n} bytes at {address:#x}")

            hook = mu.hook_add(UC_HOOK_MEM_WRITE, reject_write,
                               begin=self.out_addr, end=self.out_addr + size - 1)
        try:
            status = self.vm.call(self.vm.syms["a9clut_materialize_bank"],
                                  self.env_addr, len(env), self.base_addr if base is not None else 0,
                                  strength, stack_words=(self.out_addr,))
        finally:
            if expected:
                mu.hook_del(hook)
        self.assertEqual(ctypes.c_int32(status).value, expected)
        actual = bytes(mu.mem_read(self.out_addr, size))
        if expected:
            self.assertEqual(actual, before)
        return actual

    def test_all_strengths_and_real_expansion(self):
        env, base = self.fixture()
        for strength in STRENGTHS:
            bank = self.materialize(env, base, strength)
            for branch, (off, _) in BRANCHES.items():
                with self.subTest(strength=strength, branch=branch):
                    ref = getattr(base, branch + "_cc1")
                    authored = WORDS.unpack_from(env, off)
                    dst = getattr(m1.BankPayload, branch + "_cc1").offset
                    mixed = WORDS.unpack_from(bank, dst)
                    self.assertEqual(list(mixed), cc1_oracle(ref, authored, strength))
                    if strength == 100:
                        self.assertEqual(bank[dst:dst + WORDS.size], env[off:off + WORDS.size])
                    if strength == 50 and branch == "photo":
                        self.assertEqual((mixed[4], mixed[12]), (16001, 16766))
                        self.assertEqual((mixed[0] + mixed[8], mixed[0] + mixed[16]), (HIGH, HIGH))
                        self.assertEqual((mixed[1] + mixed[9], mixed[1] + mixed[17]), (LOW, LOW))
                    self.vm.call(self.vm.syms["a9clut_cp_expand_cc1"], self.expand_addr,
                                 self.out_addr + dst, 0)
                    expanded = WORDS.unpack(self.vm.mu.mem_read(self.expand_addr, WORDS.size))
                    self.assertEqual(expanded, mixed[:8] + tuple(
                        mixed[i % 8] + mixed[i] for i in range(8, 24)))

    def test_reject_invalid_source_or_calibration_before_any_write(self):
        env, base = self.fixture()
        good_100 = self.materialize(env, None, 100)
        for branch, (off, _) in BRANCHES.items():
            for j, b, d in ((8, HIGH, 1), (16, LOW, -1)):
                bad_env = bytearray(env)
                bad_src = [0] * 24
                bad_src[0], bad_src[j] = b, d
                set_cc1(bad_env, branch, bad_src)
                bad_base = m1.StBaseline.from_buffer_copy(bytes(base))
                bad_ref = getattr(bad_base, branch + "_cc1")
                bad_ref[:] = bad_src
                for strength in STRENGTHS:
                    with self.subTest(branch=branch, delta=j, strength=strength):
                        self.materialize(bad_env, base, strength, FORMAT)
                        if strength < 100:
                            self.materialize(env, bad_base, strength, BAD_ARG)
                        else:
                            # 100% has no weak endpoint and must ignore the calibration.
                            self.assertEqual(self.materialize(env, bad_base, strength), good_100)


if __name__ == "__main__":
    unittest.main(verbosity=2)
