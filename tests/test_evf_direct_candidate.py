"""Compare the standalone Thumb component with both native callback outputs."""
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm_const as arm

from factory_evf_rebuild import (
    BASE, GAMMA_SIZE, META_SIZE, RECORD_SIZE, ROOT, STOCK_RECORD,
    FactoryEvfRebuild, record_bytes,
)

REQUIRED = 15
PAIR_SIZE = GAMMA_SIZE + META_SIZE


class Candidate:
    MEMORY, RETURN = 0x02000000, 0x03000000
    GUARD = b"EvfGuard"

    def __init__(self, directory):
        native = ROOT / "native/a9clut"
        elf_path = directory / "evf_direct.elf"
        subprocess.run([
            sys.executable, "-m", "ziglang", "cc", "-target", "thumb-freestanding-eabi",
            "-mcpu=cortex_r5", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-nostdlib",
            "-Wl,-e,a9evf_direct_candidate",
            "-I" + str(native / "common"), str(native / "cp/evf_direct.c"), "-o", str(elf_path),
        ], check=True)
        self.vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        self.vm.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_R5)
        with elf_path.open("rb") as stream:
            elf = ELFFile(stream)
            self.entry = elf.header.e_entry
            mapped = set()
            for segment in elf.iter_segments(type="PT_LOAD"):
                start, size = segment["p_vaddr"], segment["p_memsz"]
                for page in range(start & -0x1000, start + size, 0x1000):
                    if page not in mapped:
                        self.vm.mem_map(page, 0x1000)
                        mapped.add(page)
                if segment["p_filesz"]:
                    self.vm.mem_write(start, segment.data())
        self.vm.mem_map(self.MEMORY, 0xa000)

    def call(self, factory, original, live, work, *, evidence=REQUIRED, in_place=False,
             live_in_output=False):
        vm, base = self.vm, self.MEMORY
        factory_ptr, original_ptr, live_ptr = (base + n for n in (0x1008, 0x2008, 0x3008))
        out = factory_ptr if in_place else base + 0x4008
        before = factory if in_place else bytes([0xa7]) * PAIR_SIZE
        buffers = {factory_ptr: factory, original_ptr: original, live_ptr: live, out: before}
        if live_in_output:
            assert not in_place
            del buffers[live_ptr]
            offset = 0x100
            live_ptr = out + offset
            buffers[out] = before[:offset] + live + before[offset + len(live):]
        for ptr, content in buffers.items():
            vm.mem_write(ptr - 8, self.GUARD + content + self.GUARD)
        sp = base + 0x9800
        vm.mem_write(sp, struct.pack("<3I", len(live), work, evidence))
        for reg, value in zip((arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1,
                               arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3,
                               arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR),
                              (out, factory_ptr, original_ptr, live_ptr, sp, self.RETURN),
                              strict=True):
            vm.reg_write(reg, value)
        low_sp = sp
        wrote_out = False

        def sample_sp(machine, *_):
            nonlocal low_sp
            low_sp = min(low_sp, machine.reg_read(arm.UC_ARM_REG_SP))

        def observe_write(machine, access, address, size, value, data):
            nonlocal low_sp, wrote_out
            if address < out + PAIR_SIZE and address + size > out:
                wrote_out = True
            if sp - 0x1000 <= address < sp:
                low_sp = min(low_sp, address)

        code_hook = vm.hook_add(uc.UC_HOOK_CODE, sample_sp)
        write_hook = vm.hook_add(uc.UC_HOOK_MEM_WRITE, observe_write)
        try:
            vm.emu_start(self.entry, self.RETURN, count=100000)
        finally:
            vm.hook_del(write_hook)
            vm.hook_del(code_hook)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == self.RETURN
        assert vm.reg_read(arm.UC_ARM_REG_SP) == sp
        accepted = vm.reg_read(arm.UC_ARM_REG_R0)
        assert accepted in (0, 1)
        assert wrote_out == bool(accepted)
        if not live_in_output:
            assert sp - low_sp <= 256, f"normal candidate stack: {sp - low_sp} bytes"
        for ptr, content in buffers.items():
            assert bytes(vm.mem_read(ptr - 8, 8)) == self.GUARD
            assert bytes(vm.mem_read(ptr + len(content), 8)) == self.GUARD
            if ptr != out or not accepted:
                assert bytes(vm.mem_read(ptr, len(content))) == content
        return accepted, bytes(vm.mem_read(out, PAIR_SIZE))


def tagged_curve(record):
    """Change geometry, valid interior Y, and both groups of metadata."""
    record = bytearray(record_bytes(record))
    div = record[0x204:0x210]
    # Permute two different exponents in the wider segments: same total count.
    a, b = next((a, b) for a in range(6, 12) for b in range(a + 1, 12) if div[a] != div[b])
    div[a], div[b] = div[b], div[a]
    record[0x204:0x210] = div
    values = struct.unpack_from("<129I", record)
    i = next(i for i in range(1, 128) if values[i] > values[i - 1])
    struct.pack_into("<I", record, 4*i, values[i - 1])
    struct.pack_into("<IIH", record, 0x210, 0xabc00123, 0xdef00456, 0x789)
    struct.pack_into("<I", record, 0x224, 0x34567)
    record[0x228:0x239] = bytes(range(0x81, 0x92))
    struct.pack_into("<I", record, 0x23c, 0x43352719)
    return record_bytes(record)


class EvfDirectTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.candidate = Candidate(Path(directory.name))
        cls.factory = FactoryEvfRebuild()
        off = STOCK_RECORD - BASE
        cls.stock = cls.factory.stock[off:off + RECORD_SIZE]
        cls.looks = {
            look: bytes(json.loads((ROOT / "build/a7m4-public-looks" /
                                   f"filters_fuji_{look}.json").read_bytes())
                        ["parameters"]["live"]["gamma"]["records"][0])
            for look in ("acros", "velvia")
        }
        cls.tagged = tagged_curve(cls.looks["velvia"])

    def check_candidate(self, native, meta, original, live, expected, **call_options):
        work, companion = expected
        self.assertEqual(native.address, work.address)
        accepted, actual = self.candidate.call(native.raw + meta.raw, original, live,
                                                native.address, **call_options)
        self.assertEqual(accepted, 1)
        self.assertEqual(actual[:GAMMA_SIZE], work.raw)
        self.assertEqual(actual[GAMMA_SIZE:], companion.raw)

    def test_full_factory_equivalence(self):
        for bank in (0, 1):
            native, meta = self.factory.rebuild(active_bank=bank)
            for name, live in {
                "stock": self.stock, **self.looks, "changed Y/div/meta": self.tagged,
            }.items():
                with self.subTest(bank=bank, record=name):
                    self.check_candidate(native, meta, self.stock, live,
                                         self.factory.rebuild(live, active_bank=bank))
        # The source can also be a non-stock record; replacing it in-place
        # must preserve the native addresses and every unrelated field.
        self.check_candidate(*self.factory.rebuild(self.tagged), self.tagged, self.stock,
                             self.factory.rebuild(), in_place=True)
        # Keep the previous behavior when live overlaps the destination.
        self.check_candidate(*self.factory.rebuild(), self.stock, self.tagged,
                             self.factory.rebuild(self.tagged), live_in_output=True)

    def test_reject_without_touching_either_output(self):
        native, meta = self.factory.rebuild()
        pair = native.raw + meta.raw
        acros = self.looks["acros"]
        overridden, over_meta = self.factory.rebuild(late_override=acros)
        mixed, mixed_meta = self.factory.rebuild(
            record_resolver=lambda phase, *_: self.tagged if phase == 2 else None)
        malformed = bytearray(acros)
        malformed[0x204] = 0xff
        bad_y = bytearray(acros)
        struct.pack_into("<I", bad_y, 4, 0x40000)
        cases = [
            ("late override", overridden.raw + over_meta.raw, acros, native.address, REQUIRED),
            ("different companion reread", mixed.raw + mixed_meta.raw, acros, native.address, REQUIRED),
            ("other slot address", pair, acros, native.address ^ 4, REQUIRED),
            ("bad divisions", pair, bytes(malformed), native.address, REQUIRED),
            ("bad Y", pair, bytes(bad_y), native.address, REQUIRED),
            ("short record", pair, acros[:-1], native.address, REQUIRED),
            ("unknown mode", pair, acros, native.address, REQUIRED | 16),
        ]
        for i, name in enumerate(("ordinary rebuild", "main source", "actual copy", "no override")):
            cases.append((f"missing {name} evidence", pair, acros, native.address, REQUIRED ^ (1 << i)))
        for off in (6, 0x30, 0x230, 0x260, 4 + 0x46c,
                    GAMMA_SIZE + 0x10, GAMMA_SIZE + 0x20, GAMMA_SIZE + 0x24):
            damaged = bytearray(pair)
            damaged[off] ^= 1
            cases.append((f"mismatched factory field {off:#x}", bytes(damaged),
                          acros, native.address, REQUIRED))
        for name, before, live, address, evidence in cases:
            with self.subTest(case=name):
                self.assertEqual(self.candidate.call(before, self.stock, live, address,
                                                     evidence=evidence, in_place=True),
                                 (0, before))
                self.assertEqual(self.candidate.call(before, self.stock, live, address,
                                                     evidence=evidence),
                                 (0, bytes([0xa7]) * PAIR_SIZE))


if __name__ == "__main__":
    unittest.main(verbosity=2)
