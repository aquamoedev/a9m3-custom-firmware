"""Run the original A9M3 photo grid packer against an independent A7M4 oracle."""
import hashlib
import struct

import unicorn as uc
from unicorn import arm_const as arm

from test_a9clut_cp_unicorn import A9M3_CP_BIN, ROOT
from test_factory_gamma_work import STOCK_SHA


class FactoryGridWork:
    BASE, ENTRY, STORE = 0x108000, 0x246450, 0x246B04
    TABLE, WORDS, SLOT_BYTES = 0x1160D1C, 405, 0x654
    TABLE_SHA = '7073168e25aad9fbb9c6924dad4ebdbd1ac187a7807ebdabbc04bfb47bb49bc1'
    A7_TABLE_OFFSET = 0xC75FA4

    def __init__(self, peer):
        self.peer = peer
        mu = peer.mu
        with A9M3_CP_BIN.open('rb') as f:
            assert hashlib.file_digest(f, 'sha256').hexdigest() == STOCK_SHA
            f.seek((self.ENTRY & ~0xfff) - self.BASE)
            code = f.read(0x1000)
            f.seek(self.TABLE - self.BASE)
            table = f.read(self.WORDS * 2)
        a7 = (ROOT.parent / 'unpacked/a7m4_fw/firmware.tar_unpacked/0700_part_image'
              '/dev/nflasha8_unpacked/cpapp-b.bin')
        with a7.open('rb') as f:
            f.seek(self.A7_TABLE_OFFSET)
            reference_table = f.read(self.WORDS * 2)
        assert hashlib.sha256(table).hexdigest() == hashlib.sha256(reference_table).hexdigest() == self.TABLE_SHA
        self.order = struct.unpack('<405H', reference_table)
        assert sorted(self.order) == list(range(self.WORDS))

        code_page = self.ENTRY & ~0xfff
        mu.mem_write(code_page, code)
        mu.mem_protect(code_page, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        table_page = self.TABLE & ~0xfff
        table_span = ((self.TABLE + len(table) + 0xfff) & ~0xfff) - table_page
        mu.mem_map(table_page, table_span)
        mu.mem_write(self.TABLE, table)
        mu.mem_protect(table_page, table_span, uc.UC_PROT_READ)

        # Synthetic native call context. The selected bank's input stays in
        # the same VM and is read by the factory instructions through G[2].
        self.g = peer.SCRATCH + 0x18000
        self.work, self.shared, self.slot_record = self.g + 0x100, self.g + 0x400, self.g + 0xC00
        self.input_header = self.g + 0xD00
        self.sram = self.g + 0x1100
        self.dst = self.sram + 2 * self.SLOT_BYTES
        self.guard_left = bytes(range(16))
        self.guard_right = bytes(range(240, 256))
        mu.mem_write(self.dst - 16, self.guard_left + b'\xA5' * self.SLOT_BYTES + self.guard_right)
        mu.mem_write(self.g, struct.pack('<5I', 0, 0, self.work, self.shared, self.slot_record))
        mu.mem_write(self.shared + 0x6B0, struct.pack('<I', self.sram))
        mu.mem_write(self.slot_record + 0x0B, b'\x02')
        # Copy branch (not Create); debug logging off. A[1]+6 is checked in run().
        mu.mem_write(self.input_header + 0x2F, b'\x08')

    def run(self, a, source, grid):
        mu = self.peer.mu
        _, descriptor = struct.unpack('<2I', mu.mem_read(a, 8))
        assert source and mu.mem_read(descriptor + 6, 1) == b'\0'
        mu.mem_write(a, struct.pack('<I', self.input_header))
        mu.mem_write(self.work + 0x184, struct.pack('<IBB', source, 1, 0))
        expected = [None] * self.WORDS
        negative = 0
        for k in range(5):
            for i in range(9):
                for j in range(9):
                    values = [plane[k][i][j] for plane in grid]
                    assert all(-64 <= v <= 63 for v in values)
                    negative += sum(v < 0 for v in values)
                    hi, mid, lo = (v if v >= 0 else 128 + v for v in values)
                    expected[self.order[(k * 9 + i) * 9 + j]] = (hi * 1024**2 + mid * 1024 + lo) * 4
        assert negative and None not in expected

        writes = []
        def on_write(vm, _access, addr, size, value, _data):
            assert vm.reg_read(arm.UC_ARM_REG_PC) == self.STORE
            assert size == 4 and self.dst <= addr < self.dst + self.SLOT_BYTES
            assert (addr - self.dst) % 4 == 0
            writes.append(((addr - self.dst) // 4, value))

        hook = mu.hook_add(uc.UC_HOOK_MEM_WRITE, on_write, begin=self.sram,
                           end=self.dst + self.SLOT_BYTES + 15)
        try:
            self.peer.call(self.ENTRY, a, self.g)
        finally:
            mu.hook_del(hook)
        assert [index for index, _ in writes] == [
            self.order[(k * 9 + i) * 9 + j]
            for i in range(9) for j in range(9) for k in range(5)
        ]
        assert all(value == expected[index] for index, value in writes)
        packed = struct.pack('<405I', *expected)
        assert bytes(mu.mem_read(self.dst - 16, self.SLOT_BYTES + 32)) == self.guard_left + packed + self.guard_right
        return packed
