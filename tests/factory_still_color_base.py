"""Replay bounded A9M3 4.00 Thumb slices from a local stock CP image, with IDA-verified ranges.

The settings template supplies tables; candidate JSON is only an oracle.
This does not simulate task creation, menu selection, or the entire dispatch.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MODE_THUMB, Uc
from unicorn import arm_const as arm


# Half-open virtual address ranges, hashed from IDA's original bytes.
CODE_RANGES = (
    (0x246CB4, 0x246DDA,
     'cfc261620aa8a6ffc2689c0fb55adc90a90170cb42f3ec0f5ebf445b8c026ef1'),  # CC1 mode consumer
    (0x247F78, 0x248790,
     '0ebcb054b180fc184e112f7682a2c77d33e6fa9b18fbfd446a9344bfb377bf96'),  # selector gate through stores
    (0x248E94, 0x2490D4,
     '25ebb38b1f71b723562fcb92faffe3b9fd86e2d888e62a3d154e2283c6f4ab52'),  # shared selector
    (0x257EF0, 0x257EF4,
     'f6ce20de9b070a2851d25a7e6e9498bd88323d69df46d7b38e121732c8eac8fc'),  # constructor mode input
    (0x258062, 0x258106,
     'ba6745fab46f37718f48170ebc5a82d32a5f48a3ae07bd0e2cea4d3a866f34a0'),  # constructor choice
    (0x25812E, 0x258136,
     '0c23a8dc6f8218cfc456dc3b4f472eb1aca5426cc914a238f3bde988ec8ef824'),  # snapshot condition copy
    (0x4BEBFE, 0x4BEC06,
     '7a5c9b6de7ddc9e944e317c042f73676d31f161b0a36f2c168b57d680c5a44df'),  # snapshot payload copy
    (0x7A4970, 0x7A4B92,
     '96401b8f4d5a93dba9c8e2c63187ff1ebfbfb1c012e55a13ec65af30691f99cb'),  # A/B construction
    (0x7A4B98, 0x7A4BA0,
     'd5ef14179011eb86e7b867c1273d7c84c067602477e90a5bfd8f07e45249a338'),  # shared dispatcher call
    (0x7A6FF4, 0x7A7010,
     'f77df4e04407359be8332802c4c587d7acac48a17a25b31f2712641b0c260974'),  # shared color calls
    (0x7AA8C4, 0x7AA934,
     'ea1655c7473cd020dc85a8b7419c8efd09beb63a6a6598e6f918cb556b1aed40'),  # Block13 mode consumer
    (0x7AB662, 0x7AB788,
     '3216ce1dbce2bbd9d9b0277f660afeb82bf94f02e68e8e57df9f8b8bdeedb3f1'),  # Block13 table lookup
    (0x7AB8B4, 0x7AB992,
     '0b634be41bb56149342f18491ff1c2503439b3acac880500501b29c9bdec0db6'),  # CC1 table lookup
    (0x7AB992, 0x7ABA1A,
     'e486cad7e547f52e0e02e71794e30d4b114c267ca2ea6c4ccf7ebb92e517699f'),  # CC1 auxiliary coefficients
    (0x7C5C88, 0x7C5CA8,
     'd10fe6da2bad36e508ba9e7f5c4dff651b09f6ee2cfde5d78308724b29a4251a'),  # CC1 flags
    (0x7CD358, 0x7CD36E,
     '9f92ebef2e9a1cdb3f4c79f1aa92b7b99265a6d5a9efb3f0e0f092459e6cc8f0'),  # dispatch table call
    (0x7CDB6E, 0x7CDB72,
     '6205c2d0ac2eb5ed791c6daa7b8172e98f8aa6dbe679405d95309ffde6ff60d6'),  # CC1 auxiliary pointer
    (0x7CDEB2, 0x7CDEBC,
     '632ca29f50a726a7638dffbe5935ff84bdea7f4f8a61e7d6456783d8d28a3bfd'),  # dispatch 0 color edge
)
DISPATCH_RANGE = (0xDF6350, 0xDF6354,
                  '1ba69c305cd3b1e16c605452e006948bcca0ff9327b153788385a3eb0ae77663')
CP_VA_BASE = 0x108000
CP_SHA256 = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
CN2_SHA256 = '3f34a20e950b5b13bf4de82861437bb7651490b279db90e07bfded127e5ce562'
ROOT = Path(__file__).resolve().parents[1]
STOCK_CP = (ROOT.parent / 'unpacked/a9m3_fw/firmware.tar_unpacked'
            / '0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin')
TEMPLATE = (ROOT.parent / 'unpacked/a9m3_fw/firmware.tar_unpacked'
            / '0110_backup/SYSIPSX-DSLR/OS/CX89601_CN2.bin')
TASK = 0x04000000
STACK = 0x04205000
DESC = TASK + 0x343C
CHOICE = DESC + 0x24
STOP = 0x04300000
CC1_BANK = 0x1830350
MATRIX_BANK = 0x1832850



def read_cp_ranges(path):
    image = path.read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    if digest != CP_SHA256:
        raise ValueError(f'{path}: stock CP SHA-256 mismatch (got {digest})')
    ranges = {}
    for start, end, expected in (*CODE_RANGES, DISPATCH_RANGE):
        first, limit = start - CP_VA_BASE, end - CP_VA_BASE
        if not 0 <= first < limit <= len(image):
            raise ValueError(f'CP interval {start:#x}..{end:#x} is outside the file')
        data = image[first:limit]
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f'CP interval {start:#x}..{end:#x} differs from IDA')
        ranges[start] = data
    return ranges


class Replay:
    def __init__(self, template, cp_ranges):
        self.vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.pages = set()
        for start, _, _ in CODE_RANGES:
            self.write(start, cp_ranges[start])
        self.map(TASK, 0x7000)
        self.map(STACK - 0x4000, 0x5000)
        self.map(STOP, 0x1000)
        self.map(0x02120000, 0x10000)
        self.map(0x0182F000, 0xB000)
        table = DISPATCH_RANGE[0]
        self.write(table, cp_ranges[table])
        for va, offset, size in (
            (0x182F150, 0x1CCB90, 0x1200),   # BKID 0x02A40000
            (CC1_BANK, 0x1CDD94, 0x2000),     # BKID 0x02A40001
            (0x1B4F07E, 0x1CFD98, 0x300),    # BKID 0x02A40002
            (0x1832350, 0x1D1CB4, 0x400),    # BKID 0x02A40009
            (MATRIX_BANK, 0x1D24C4, 0x7000), # BKID 0x02A4000D
        ):
            payload = template[offset:offset + size]
            assert len(payload) == size
            self.write(va, payload)
        self.reads = []
        self.stop = None
        self.vm.hook_add(UC_HOOK_CODE, self.stop_at)
        self.vm.hook_add(UC_HOOK_MEM_READ, self.log_read)

    def stop_at(self, vm, addr, size, _data):
        if addr == self.stop:
            vm.emu_stop()
        else:
            assert any(start <= addr and addr + size <= end
                       for start, end, _ in CODE_RANGES), f'unreplayed code: {addr:#x}'

    def log_read(self, _vm, _access, addr, size, _value, _data):
        if CC1_BANK <= addr < MATRIX_BANK + 0x7000:
            self.reads.append((addr, size))

    def map(self, addr, size):
        for page in range(addr & ~0xFFF, (addr + size + 0xFFF) & ~0xFFF, 0x1000):
            if page not in self.pages:
                self.vm.mem_map(page, 0x1000)
                self.pages.add(page)

    def write(self, addr, data):
        self.map(addr, len(data))
        self.vm.mem_write(addr, data)

    def word(self, addr):
        return struct.unpack('<I', self.vm.mem_read(addr, 4))[0]

    def regs(self, **values):
        for name, value in values.items():
            self.vm.reg_write(getattr(arm, 'UC_ARM_REG_' + name.upper()), value)

    def reg(self, name):
        return self.vm.reg_read(getattr(arm, 'UC_ARM_REG_' + name.upper()))

    def run(self, start, stop):
        self.stop = stop
        self.vm.emu_start(start | 1, 0, count=4096)
        assert self.reg('pc') == stop, hex(self.reg('pc'))

    def build(self):
        # Start after the early platform helpers. Supply their work base
        # and the surviving frame and P (task+0x20) registers.
        self.regs(sp=STACK, r0=DESC, r7=STACK + 0x11A4, r10=TASK + 0x20)
        self.run(0x7A4970, 0x7A4B92)
        self.a, self.b = STACK + 0x1C0, STACK + 0x6C
        assert self.word(self.a) == self.word(self.reg('r0')) == STACK + 0x1E8
        assert self.reg('r3') == TASK + 0x20
        assert self.word(self.a + 4) == DESC
        assert self.word(self.a + 8) == 0x21228C8
        assert self.word(self.b + 8) == CHOICE
        # Skip the parameter constructor, stop at shared dispatcher entry.
        self.run(0x7A4B98, 0x7CD32E)
        assert self.reg('r0') == self.a and self.reg('r1') == STACK + 0x1C

    def dispatch_case0(self):
        outer = STACK + 0x1C
        # Supply dispatch byte 0; its production writer and the other
        # calls made by the dispatcher are outside this replay.
        self.write(self.word(outer + 8) + 0xB, bytes(1))
        self.regs(r4=self.a, r5=outer)
        self.run(0x7CD358, 0x7CDBD0)
        assert self.reg('r0') == self.a and self.reg('r1') == outer
        # Take the verified late edge in case 0. The conditions leading to
        # this edge and the calls that populate the descriptor are skipped.
        self.regs(r9=self.a, r4=outer, sp=STACK-0x1000)
        self.run(0x7CDEB2, 0x7A6FF4)
        assert self.reg('r0') == self.a and self.reg('r1') == self.b
        self.run(0x7A6FF4, 0x247E14)
        assert self.reg('r0') == self.a and self.reg('r1') == self.b
        # Both following native BLs pass the same A/B pair.
        self.run(0x7A7000, 0x246CB4)
        assert self.reg('r0') == self.a and self.reg('r1') == self.b
        self.run(0x7A7008, 0x7AA588)
        assert self.reg('r0') == self.a and self.reg('r1') == self.b

    def select(self, desc34):
        # Fixture post-snapshot P fields: 0/0/0 at +118/+128/+164.
        # The stock constructor derives choice +2E from these inputs.
        obj = self.word(self.a)
        self.write(obj + 0x2E, b'\xff')
        self.regs(r0=obj, r4=TASK + 0x20)
        self.run(0x257EF0, 0x257EF4)
        self.run(0x258062, 0x25810A)
        assert self.vm.mem_read(obj + 0x2E, 1)[0] == 0
        payload = STOP + 0x100
        self.write(payload + 0xAFC, struct.pack('<I', desc34))
        self.regs(r0=TASK + 0x20, r1=payload)
        self.run(0x4BEBFE, 0x4BEC06)
        self.regs(r0=obj, r4=TASK + 0x20)
        self.run(0x25812E, 0x258136)
        assert self.vm.mem_read(obj + 0x34, 1)[0] == desc34
        # Supply the direct CC1 branch's live frame and conditions. The
        # native selector and stores execute in one run; no fixture copies
        # the selector result or supplies the destination at the stores.
        self.write(obj + 0x01, bytes((1,)))
        self.write(obj + 0x18, bytes((1, 2)))
        self.write(obj + 0x1A, bytes((1,)))
        tmp_sp = STACK - 0x2000
        self.write(tmp_sp + 0x0C, struct.pack('<I', self.b) + bytes(9))
        self.regs(sp=tmp_sp, r1=obj, r8=obj, r9=0, r10=0, r11=self.a, r4=1)
        self.run(0x247F78, 0x248790)
        if desc34 == 3:
            assert self.vm.mem_read(tmp_sp + 0x16, 1)[0] == 0xFF
        return self.vm.mem_read(self.word(self.b + 8), 2)[1]

    def cc1_entry(self):
        self.regs(sp=STACK - 0x1000, lr=STOP | 1, r0=self.a, r1=self.b)
        self.run(0x246CB4, 0x7AB8B4)
        assert self.reg('r2') == self.a
        return self.reg('r1')

    def matrix_entry(self, group):
        self.regs(sp=STACK - 0x1000, lr=STOP | 1, r6=self.a, r5=group)
        self.run(0x7AA8C4, 0x7AB662)
        assert self.reg('r2') == self.a and self.reg('r1') == group
        return self.reg('r3')

    def check_cc1(self, expected):
        assert self.cc1_entry() == 0
        output = self.reg('r0')
        self.regs(lr=STOP | 1)
        self.reads.clear()
        self.run(0x7AB8B4, STOP)
        assert (CC1_BANK + 0x1200, 1) in self.reads
        base = CC1_BANK + 0x1250
        assert all((base + 2 * i, 2) in self.reads for i in range(24))
        values = struct.unpack('<24h', self.vm.mem_read(output, 48))
        # Undo the native SXTAH additions to compare B,dA1,dA2.
        raw = list(values[:8]) + [((values[i] - values[i % 8] + 32768)
                                  & 65535) - 32768 for i in range(8, 24)]
        assert raw == expected

    def check_matrix(self, expected):
        self.reads.clear()
        for group in range(16):
            assert self.matrix_entry(group) == 0
            output = self.reg('r0')
            self.regs(lr=STOP | 1)
            self.run(0x7AB662, STOP)
            values = struct.unpack('<27h', self.vm.mem_read(output, 54))
            for end in range(3):
                a, b, c, d, e, f = expected[(end * 16 + group) * 6:][:6]
                assert values[end * 9:][:9] == (
                    a + b, -a, -b, -c, c + d, -d, -e, -f, e + f
                )
        assert (MATRIX_BANK + 0x196, 1) in self.reads
        base = MATRIX_BANK + 0x1E0
        assert {(base + 2*i, 2) for i in range(288)} <= set(self.reads)
        actual = struct.unpack('<288h', self.vm.mem_read(base, 576))
        assert actual == tuple(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cp', type=Path, default=STOCK_CP)
    parser.add_argument('--template', type=Path, default=TEMPLATE)
    args = parser.parse_args()
    candidate = json.loads((ROOT / 'docs/cn2-mode0-color-candidates.json').read_text(encoding='utf-8'))
    cc1 = [v for row in candidate['cc1'] for v in row]
    matrix = [v for end in candidate['block13'] for row in end for v in row]
    cp_ranges = read_cp_ranges(args.cp)
    print(f'[PASS] stock CP SHA-256 and {len(cp_ranges)} IDA-verified ranges')
    template = args.template.read_bytes()
    if hashlib.sha256(template).hexdigest() != CN2_SHA256:
        raise ValueError('expected the original ILCE-9M3 4.00 CN2 settings template')
    replay = Replay(template, cp_ranges)
    replay.build()
    replay.dispatch_case0()
    print('[PASS] stock A/B construction and dispatch-0 call edges')
    assert replay.select(0) == 0
    replay.check_cc1(cc1)
    replay.check_matrix(matrix)
    assert replay.select(3) == 0x31
    assert replay.cc1_entry() == 0x31
    assert replay.matrix_entry(0) == 0x31
    print('[PASS] choice 0, +0x34=0: both consumers select mode 0; CC1 24/24, Block13 288/288')
    print('[PASS] choice 0, +0x34=3: both consumers receive mode 0x31 on the replayed edges')


if __name__ == '__main__':
    main()
