#!/usr/bin/env python3
"""Comprehensive static + Unicorn Thumb-2 verification for A9M3 third-party lens
AF-C >15fps & AF drive frequency unlock V2 (cpapp-b.bin / nflasha8).
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_SP,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import build_a9m3_lens_unlock as builder


class CpEmulator:
    def __init__(self, cp_bytes: bytes):
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.uc.mem_map(0x00100000, 0x01D00000)
        self.uc.mem_map(0x02000000, 0x00100000)
        self.uc.mem_write(0x00108000, cp_bytes)
        self.lens_data_ptr = 0x01AA32F0
        self.uc.mem_write(0x01AAF528, struct.pack("<I", self.lens_data_ptr))

    def setup_lens(
        self,
        lens_id: int,
        focus_mode: int = 4,  # 4 = AF-C
        byte_51: int = 0x04,  # all high-speed bits = 0 (worst-case 3rd-party lens)
        byte_5c_to_5f: bytes = b"\x00\x00\x00\x00",
        cmd_mask_13a: bytes = b"\xff" * 16,
        byte_161: int = 0x00,  # worst-case 0 (lens does not set cmd 0x3d bits)
    ) -> None:
        self.uc.mem_write(0x013B7760, struct.pack("<I", 1))
        self.uc.mem_write(0x01AAF30C, struct.pack("<I", 5))
        self.uc.mem_write(0x01AAF30C + 0x10, struct.pack("<I", focus_mode))
        self.uc.mem_write(0x01AAF30C + 0x15, b"\x01")
        self.uc.mem_write(0x014BA640, b"\x00" * 0x20)
        self.uc.mem_write(0x017B0B28, b"\x00" * 0x70)  # cmd support table = 0
        self.uc.mem_write(self.lens_data_ptr, b"\x00" * 0x200)
        self.uc.mem_write(self.lens_data_ptr + 0x22, b"\x01")
        self.uc.mem_write(self.lens_data_ptr + 0x2B, struct.pack("<H", lens_id))
        self.uc.mem_write(self.lens_data_ptr + 0x51, bytes([byte_51]))
        self.uc.mem_write(self.lens_data_ptr + 0x5C, byte_5c_to_5f)
        self.uc.mem_write(self.lens_data_ptr + 0x13A, cmd_mask_13a)
        self.uc.mem_write(self.lens_data_ptr + 0x161, bytes([byte_161]))

    def call(self, va: int, r0: int = 0, r1: int = 0) -> int:
        self.uc.reg_write(UC_ARM_REG_SP, 0x02080000)
        self.uc.reg_write(UC_ARM_REG_LR, 0x00100001)
        self.uc.reg_write(UC_ARM_REG_R0, r0)
        self.uc.reg_write(UC_ARM_REG_R1, r1)
        self.uc.emu_start(va | 1, 0x00100000, count=4000)
        return self.uc.reg_read(UC_ARM_REG_R0)


def test_build_and_exact_diff():
    manifest = builder.build()
    stock_img = builder.LIVE_NFLASH8.read_bytes()
    patched_img = builder.OUT_IMG.read_bytes()
    assert len(patched_img) == len(stock_img) == 64 * 1024 * 1024

    expected_offsets = set()
    for p in builder.PATCHES:
        base = builder.CP_PART_OFF + (p["va"] - builder.CP_LOAD_BASE)
        for i, (b0, b1) in enumerate(zip(p["expected"], p["patched"])):
            if b0 != b1:
                expected_offsets.add(base + i)

    diffs = {i for i in range(len(stock_img)) if stock_img[i] != patched_img[i]}
    assert diffs == expected_offsets, f"Unexpected diff offsets: {diffs ^ expected_offsets}"
    builder.verify_fat12_cpapp(patched_img)
    assert len(manifest["patches"]) == len(builder.PATCHES)


def test_disassembly_of_patched_sites():
    cp = builder.OUT_CPAPP.read_bytes()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    for p in builder.PATCHES:
        off = p["va"] - builder.CP_LOAD_BASE
        code = cp[off : off + len(p["patched"])]
        insns = list(md.disasm(code, p["va"]))
        assert sum(i.size for i in insns) == len(p["patched"]), f"Decode fail @ {p['name']}"


def test_unicorn_stock_vs_patched_v2_worst_case_third_party():
    stock_img = builder.LIVE_NFLASH8.read_bytes()
    stock_cp = stock_img[builder.CP_PART_OFF : builder.CP_PART_OFF + builder.CP_SIZE]
    patched_cp = builder.OUT_CPAPP.read_bytes()

    for label, lid in [("Sony_GM", 0x8051), ("Sigma_DG_DN", 0xC123), ("Tamron_G2", 0xC890), ("Viltrox_LAB", 0xF001)]:
        # Worst-case 3rd-party lens: +0x51=0x04, +0x15c..+0x16c=0x00!
        e_stock = CpEmulator(stock_cp)
        e_stock.setup_lens(lid, focus_mode=4, byte_51=0x04, byte_161=0x00)
        e_stock.call(0xB2FDD4, lid)
        assert e_stock.call(0xB2FC7C) == (1 if lid < 0xC000 else 0)
        assert e_stock.call(0xB28974) == 0
        assert e_stock.call(0xB2F074) == 0
        assert e_stock.call(0xB2F0CC) == 0xFF
        assert e_stock.call(0xB28922) == 0

        e_pat = CpEmulator(patched_cp)
        e_pat.setup_lens(lid, focus_mode=4, byte_51=0x04, byte_161=0x00)
        e_pat.call(0xB2FDD4, lid)
        assert e_pat.uc.mem_read(0x01BD1328, 1)[0] == 0, label
        assert e_pat.call(0xB2FE16) == 0, label
        assert e_pat.call(0xB2FC7C) == 1, label
        assert e_pat.call(0xB2887C) == 1, label
        assert e_pat.call(0xB28810) == 1, label
        assert e_pat.call(0xB28974) == 1, label
        assert e_pat.call(0xB2F074) == 1, label
        assert e_pat.call(0xB2F0CC) == 3, label
        assert e_pat.call(0xB28922) == 1, label
        assert e_pat.call(0x453820, 0x0A) == 1, label

        # Test 0xb289f0 DSP 0x3b capability advertisement struct (0x01bd0ff8)
        e_pat.uc.mem_write(0x01BD0FF8, b"\x00" * 0x20)
        e_pat.call(0xB289F0, r0=0x02040000)
        dsp_pkt = e_pat.uc.mem_read(0x02040000, 16)
        # byte 3 = 0xff (0x80|0x03|0x04|0x08|0x10|0x20|0x40), byte 4 = 0x0f (0x06|0x08|0x01)
        assert dsp_pkt[3] == 0xFF, f"{label}: dsp_pkt[3]={hex(dsp_pkt[3])}"
        assert (dsp_pkt[4] & 0x0F) == 0x0F, f"{label}: dsp_pkt[4]={hex(dsp_pkt[4])}"
        assert (dsp_pkt[9] & 0x80) == 0x80, f"{label}: dsp_pkt[9]={hex(dsp_pkt[9])}"
        assert (dsp_pkt[0xA] & 0x06) == 0x06, f"{label}: dsp_pkt[10]={hex(dsp_pkt[0xA])}"

        # Test 0x4505c4 LENS_DRIVE_FREQUENCY_A does not clamp req_freq=3 down to 0
        e_pat.uc.mem_write(0x01BD0D87, b"\x01\x00\x00")
        e_pat.call(0x4505C4, r0=1, r1=3)
        cmd_5b = e_pat.uc.mem_read(0x01BD0D89, 3)
        assert cmd_5b[0] == 0x5B
        assert ((cmd_5b[2] >> 1) & 3) == 3, f"{label}: {cmd_5b.hex()}"


if __name__ == "__main__":
    test_build_and_exact_diff()
    print("[PASS] test_build_and_exact_diff")
    test_disassembly_of_patched_sites()
    print("[PASS] test_disassembly_of_patched_sites")
    test_unicorn_stock_vs_patched_v2_worst_case_third_party()
    print("[PASS] test_unicorn_stock_vs_patched_v2_worst_case_third_party")
