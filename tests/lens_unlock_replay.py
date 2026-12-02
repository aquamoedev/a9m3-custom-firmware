"""Strict offline stock-instruction replay fixtures; never import device utilities.

RAM values are synthetic unless explicitly described otherwise. Lens category 4
is NOT focus mode AF-C. Synthetic IDs are not measured branded lens records.
"""
from __future__ import annotations

import struct
from pathlib import Path
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_THUMB, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import arm_const as a
from unicorn import arm64_const as a64

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build_a9m3_lens_unlock as builder

END = 0x100000
STACK = 0x2080000
LENS = 0x1AA32F0
STATE = 0x2100000
ARG = 0x2140000
OUT = 0x2150000


class CP:
    def __init__(self, data: bytes):
        self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.u.mem_map(0x100000, 0x2200000)
        self.u.mem_write(builder.CP_LOAD_BASE, data)
        self.trace = []
        self.writes = []
        self.boundaries = {}
        self.u.hook_add(UC_HOOK_CODE, self._step)
        self.u.hook_add(UC_HOOK_MEM_WRITE, self._write)

    def _step(self, u, pc, size, _):
        self.trace.append(pc)
        # Hooked boundaries are explicitly supplied test fixtures, not emulated hardware.
        if pc in self.boundaries:
            self.boundaries[pc](self)
        elif not builder.CP_LOAD_BASE <= pc < builder.CP_LOAD_BASE + builder.CP_SIZE:
            raise AssertionError(f"Execution escaped stock image: {pc:#x}")

    def _write(self, u, access, address, size, value, _):
        if not STACK - 0x1000 <= address < STACK + 0x100:
            self.writes.append((address, size, value & ((1 << (size * 8)) - 1)))

    def word(self, address, value):
        self.u.mem_write(address, struct.pack("<I", value))

    def byte(self, address, value):
        self.u.mem_write(address, bytes([value]))

    def read(self, address, size):
        return bytes(self.u.mem_read(address, size))

    def ret(self, value=0):
        self.u.reg_write(a.UC_ARM_REG_R0, value)
        self.u.reg_write(a.UC_ARM_REG_PC, self.u.reg_read(a.UC_ARM_REG_LR))

    def run(self, entry, *args, end=END, count=20000):
        self.trace.clear()
        self.writes.clear()
        self.u.reg_write(a.UC_ARM_REG_SP, STACK)
        self.u.reg_write(a.UC_ARM_REG_LR, END | 1)
        for reg, value in zip((a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3), args):
            self.u.reg_write(reg, value)
        self.u.emu_start(entry | 1, end, count=count)
        if self.u.reg_read(a.UC_ARM_REG_PC) != end:
            raise AssertionError(f"Did not reach stop {end:#x}: PC={self.u.reg_read(a.UC_ARM_REG_PC):#x}")
        if self.u.reg_read(a.UC_ARM_REG_SP) != STACK:
            raise AssertionError("Unbalanced stack")
        return self.u.reg_read(a.UC_ARM_REG_R0)

    def lens(self, ident=0xC123, *, category=4, status=5, present=1,
             byte51=4, override=0, classifier_override=0, pointer=True):
        self.word(0x1AAF528, LENS if pointer else 0)
        self.word(0x13B7760, present)
        self.word(0x1AAF30C, status)
        self.word(0x1AAF31C, category)
        self.byte(0x1AAF321, 1)
        self.u.mem_write(0x14BA640, bytes(0x20))
        self.byte(0x14BA657, classifier_override)
        self.byte(0x14BA658, override)
        self.u.mem_write(LENS, bytes(0x200))
        self.byte(LENS + 0x22, 1)
        self.u.mem_write(LENS + 0x2B, struct.pack("<H", ident))
        self.byte(LENS + 0x51, byte51)
        self.u.mem_write(0x17B0B28, bytes(0x70))
        self.run(0xB2FDD4, ident)

    def cadence_tables(self, floor=8, fallback=(33,66,100,8)):
        # Actual stock pointer table, fixture values at its RAM destinations.
        # Fields at +24/+28/+32/+20 correspond to selectors 0/1/2/3.
        for selector, table in enumerate((0x13C1260, 0x13C1280, 0x13C12A0, 0x13C1240)):
            for i in range(8):
                dest = struct.unpack("<I", self.read(table + i * 4, 4))[0]
                if dest:
                    value = fallback[selector]
                    self.u.mem_write(dest, struct.pack("<H", value) if selector in (1, 2) else bytes([value]))
        for i in range(8):
            dest = struct.unpack("<I", self.read(0x13C1240 + i * 4, 4))[0]
            self.byte(dest, floor)
        self.byte(0x1B030B7, 0)

    def cadence(self, rate, selector=0, *, floor=8, first_floor=0, vendor_floor=0, boost=0, auxiliary=0):
        self.cadence_tables(floor)
        self.u.mem_write(ARG, bytes(0x40))
        self.word(ARG, 1)
        self.word(ARG + 4, 1)  # stock mode classifier table => 2
        self.byte(ARG + 9, boost)
        self.word(ARG + 12, rate)
        self.word(ARG + 16, selector)
        for field in (20, 24, 28, 32):
            self.word(ARG + field, rate)
        self.word(ARG + 40, auxiliary)
        self.byte(ARG + 48, first_floor)
        self.byte(ARG + 49, vendor_floor)
        self.boundaries = {0xBDF3E2: lambda vm: vm.ret(0)}  # logging only
        return self.run(0x554D54, ARG)

    def joined_secondary_cadence(self, rate, selector=0, *, floor=8, first_floor=0,
                                 boost=0, shutter_selector=4):
        """Real 52da44 -> predicate -> inversion -> bd193e -> 554d54.

        Start/stop are a bounded caller window, not complete capture scheduling.
        shutter_selector is the native ShutterType input, NOT an AF-mode enum.
        """
        self.cadence_tables(floor)
        self.u.mem_write(STATE, bytes(0x2000))
        self.byte(STATE + 0x1E38, 1)
        self.word(STATE + 0x148, 1)
        self.word(STATE + 0x12C, selector)
        self.byte(STATE + 0x134, boost)
        self.byte(STATE + 0x136, rate)
        for field in (0x130, 0x131, 0x132, 0x133):
            self.byte(STATE + field, rate)
        self.u.reg_write(a.UC_ARM_REG_R9, STATE)
        self.u.reg_write(a.UC_ARM_REG_R5, shutter_selector)
        self.u.reg_write(a.UC_ARM_REG_R6, first_floor)
        self.boundaries = {0xBDF3E2: lambda vm: vm.ret(0)}
        return self.run(0x52DA44, end=0x52DA68)


    def joined_primary_cadence(self, rate, selector=0, *, floor=8, first_floor=0,
                               boost=0, shutter_selector=4):
        """Real 4fa6b4 -> predicate -> inversion -> bd18a2 -> 554d54 window."""
        self.cadence_tables(floor)
        self.u.mem_write(STATE, bytes(0x7000))
        self.byte(STATE + 0xA41, 1)
        self.word(STATE + 0x44, 1)
        self.word(STATE + 0x34, selector)
        for field in (0x38, 0x39, 0x3A, 0x3B):
            self.byte(STATE + field, rate)
        self.word(STACK + 0x24, STATE)
        self.word(STACK + 0x1C, shutter_selector)
        for reg, value in ((a.UC_ARM_REG_R9, STATE), (a.UC_ARM_REG_R5, STATE + 0xA41),
                           (a.UC_ARM_REG_R6, 0), (a.UC_ARM_REG_R4, rate),
                           (a.UC_ARM_REG_R10, first_floor), (a.UC_ARM_REG_R11, boost)):
            self.u.reg_write(reg, value)
        self.boundaries = {0xBDF3E2: lambda vm: vm.ret(0)}
        return self.run(0x4FA6B4, end=0x4FA6F0)


class AP:
    """Only selected ELF code/data pages, exact stock bytes; no host library loading."""
    def __init__(self, data):
        if builder.sha256(data) != builder.EXPECTED_AP_SHA256:
            raise ValueError("Wrong stock AP")
        self.u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.pages = set()
        self.trace = []
        for start, end in ((0x331C000, 0x331D000), (0x1901000, 0x1903000), (0x348C000, 0x348D000), (0x450A000, 0x450B000)):
            self.map(start, end - start)
            self.u.mem_write(start, data[start:end])  # these pages lie in PT_LOAD with offset==VA
        self.map(0x54D5000, 4096)
        self.map(0x9000000, 0x20000)
        self.map(0xA000000, 4096)
        self.u.hook_add(UC_HOOK_CODE, self._step)

    def map(self, start, size):
        for page in range(start & ~4095, (start + size + 4095) & ~4095, 4096):
            if page not in self.pages:
                self.u.mem_map(page, 4096)
                self.pages.add(page)

    def _step(self, u, pc, size, _):
        self.trace.append(pc)
        if not (0x331C6C0 <= pc < 0x331C850 or 0x1901F0C <= pc < 0x1901F24):
            raise AssertionError(f"Unexpected AP instruction/call boundary {pc:#x}")

    def spot_boost(self, enum, product_index):
        self.trace.clear()
        self.u.mem_write(0x54D5500, struct.pack("<I", product_index))
        self.u.mem_write(0x9000000, b"\xa5" * 32)
        self.u.reg_write(a64.UC_ARM64_REG_X0, enum)
        self.u.reg_write(a64.UC_ARM64_REG_X1, 0x9000000)
        self.u.reg_write(a64.UC_ARM64_REG_SP, 0x9010000)
        self.u.reg_write(a64.UC_ARM64_REG_LR, 0xA000000)
        self.u.emu_start(0x331C6C0, 0xA000000, count=1000)
        assert self.u.reg_read(a64.UC_ARM64_REG_PC) == 0xA000000
        assert self.u.reg_read(a64.UC_ARM64_REG_SP) == 0x9010000
        return bytes(self.u.mem_read(0x9000000, 32))
