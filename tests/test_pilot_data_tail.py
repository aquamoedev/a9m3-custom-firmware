"""Replay original 4.00 Thumb basic blocks, never contact hardware."""
from pathlib import Path
import hashlib
import unittest

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_R4, UC_ARM_REG_PC)

IMAGE = (Path(__file__).resolve().parents[2] / 'unpacked/a9m3_fw/firmware.tar_unpacked/'
         '0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin')
BASE = 0x108000
FLAG = 0x14afc6d


@unittest.skipUnless(IMAGE.exists(), 'requires original 4.00 cpapp-b')
class TestDataTail(unittest.TestCase):
    def setUp(self):
        data = IMAGE.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe')
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.uc.mem_map(BASE, 0x13e8000)
        self.uc.mem_write(BASE, data)
        self.uc.mem_map(0x1bd6000, 4096)
        self.assertEqual(self.uc.mem_read(FLAG, 2), b'\x01\xff')

    def block(self, start, end):
        self.uc.emu_start(start | 1, end, count=64)
        self.assertEqual(self.uc.reg_read(UC_ARM_REG_PC), end)

    def test_dfs_backup_argument_and_fallback(self):
        self.block(0x5ec240, 0x5ec250)  # stop at BL, never emulate backup hardware
        self.assertEqual(self.uc.reg_read(UC_ARM_REG_R0), 0x92001f)
        self.assertEqual(self.uc.reg_read(UC_ARM_REG_R1), FLAG)
        self.uc.mem_write(FLAG, b'\0')  # model successful read of zero
        self.uc.reg_write(UC_ARM_REG_R0, 1)
        self.block(0x5ec254, 0x5ec278)
        self.uc.reg_write(UC_ARM_REG_R0, 0xffffffff)
        self.block(0x5ec254, 0x5ec26c)
        self.assertEqual(self.uc.mem_read(FLAG, 2), b'\x01\xff')

    def test_independent_latch(self):
        self.uc.reg_write(UC_ARM_REG_R4, 0x1bd6100)
        self.uc.reg_write(UC_ARM_REG_R0, 2)
        self.block(0xcacf1a, 0xcacff0)
        self.assertEqual(self.uc.reg_read(UC_ARM_REG_R2), FLAG + 1)
        self.block(0xcacff0, 0xcad0a2)
        self.assertEqual(self.uc.mem_read(FLAG, 2), b'\x01\0')
        self.uc.mem_write(0x1bd6061, b'\x01')
        self.uc.mem_write(FLAG+1, b'\xff')
        self.block(0xcacfc8, 0xcad024)
        self.assertEqual(self.uc.mem_read(FLAG, 2), b'\x01\x01')
