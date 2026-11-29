"""A9M3 4.00 ordinary EVF grid transfer, offline (run with python -B).

Stock ARM/Thumb reads a fixture runtime object, publishes its grid fields and
copies through the native wrapper and aligned memcpy to a simulated ISP
aperture. The call context, source addresses, ISP base and lock returns are
fixtures. This does not exercise stock runtime selection or image processing.
"""

import hashlib
import json
import struct
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm


ROOT = Path(__file__).resolve().parents[1]
STOCK = (ROOT.parent / 'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image'
         '/dev/nflasha8_unpacked/cpapp-b.bin')
STOCK_SHA = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
BASE = 0x108000
WORDS = 405
PACKED_BYTES = WORDS * 4
# (relative to B, number of words), in logical source / native call order.
SEGMENTS = ((0xD000, 75), (0xD200, 60), (0xD300, 60), (0xD400, 48),
            (0xD500, 50), (0xD600, 40), (0xD700, 40), (0xD800, 32))

# IDA MCP original-byte extents: wrapper, metadata + grid helper, EVF
# descriptor publisher, aligned word-only path in memcpy.
CODE = {
    (0x48481C, 0x484A0E): 'ca34a2e472e3702915aef057bd342971a1540e76c6372d3b561ecaf7f9de4aee',
    (0x7E72D6, 0x7E7422): '9e57e2e03895bc8233ed74d0f6fa4bf37e835dafb0fb8911a12326d9730ae04e',
    (0x7B9394, 0x7B9416): '83e3eda26db8a0b885180c42851558fdfb922f17fac4a3a2b4a0b0d0dbb7fd23',
    (0x6750C0, 0x675158): '5d31d852f237f96eea7b88bdf0a2a5ef66d496575311e4b2d5dd20738bb999c3',
}
META_OFFSETS = (0xAD00, 0xAD04, *range(0xAD0C, 0xAD4C, 4))
LOCK, UNLOCK = 0x65DD1C, 0x65DE7C


class FactoryEvfGridTransfer:
    """Replay in one reusable VM. stock accepts a path or the raw stock bytes.

    transfer(packed) consumes 405 little-endian uint32 words in source order
    and returns 1620 bytes gathered in that order from the eight ISP segments.
    None supplies a null source. A disabled or missing source/target leaves
    the grid intact and returns its previous contents (initially canaries).
    """

    CTX, OTHER, PARAM, RUNTIME = 0x4100000, 0x4101000, 0x4102000, 0x4103000
    DESC, SOURCE = 0x4104000, (0x4105000, 0x4105800)
    STACK, STOP = 0x4107800, 0x4108000
    TARGET, DECOY, APERTURE = 0x4200000, 0x4210000, 0xE000

    def __init__(self, stock=STOCK):
        raw = stock if isinstance(stock, bytes) else Path(stock).read_bytes()
        if hashlib.sha256(raw).hexdigest() != STOCK_SHA:
            raise ValueError('expected the original A9M3 4.00 cpapp-b.bin')
        self.mu = mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        slices = {}
        for (lo, hi), digest in CODE.items():
            data = raw[lo - BASE:hi - BASE]
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f'stock bytes differ from IDA evidence at {lo:#x}')
            slices[lo] = data
        # The two ARM bx lr instructions are only fixtures for platform locks.
        slices.update({LOCK: bytes.fromhex('1eff2fe1'), UNLOCK: bytes.fromhex('1eff2fe1')})
        pages = set()
        for address, data in slices.items():
            page = address & ~0xFFF
            if page not in pages:
                mu.mem_map(page, 0x1000)
                pages.add(page)
            mu.mem_write(address, data)
        for page in pages:
            mu.mem_protect(page, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        for address in (self.CTX, self.OTHER, self.PARAM, self.RUNTIME, self.SOURCE[0]):
            mu.mem_map(address, 0x1000, uc.UC_PROT_READ)
        for address, size in ((self.DESC, 0x1000), (self.STACK & ~0xFFF, 0x1000),
                              (self.TARGET, self.APERTURE), (self.DECOY, self.APERTURE)):
            mu.mem_map(address, size, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        mu.mem_map(self.STOP, 0x1000, uc.UC_PROT_EXEC)
        self._image = bytearray(bytes(range(256)) * (self.APERTURE // 256))
        mu.mem_write(self.TARGET, bytes(self._image))
        self._slot = 0

    def _call(self, entry, *args):
        mu = self.mu
        for reg, value in zip((arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1,
                               arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3), args):
            mu.reg_write(reg, value)
        mu.reg_write(arm.UC_ARM_REG_SP, self.STACK)
        mu.reg_write(arm.UC_ARM_REG_LR, self.STOP | 1)
        mu.emu_start(entry | 1, self.STOP, count=5000)
        assert mu.reg_read(arm.UC_ARM_REG_PC) == self.STOP, 'native call did not return'
        assert mu.reg_read(arm.UC_ARM_REG_SP) == self.STACK

    def transfer(self, packed: bytes | None, *, enabled=True,
                 target_present=True, alternate_bank=False) -> bytes:
        if packed is not None and (not isinstance(packed, bytes) or len(packed) != PACKED_BYTES):
            raise ValueError('packed grid must contain exactly 405 LE uint32 words')
        mu = self.mu
        source = 0 if packed is None else self.SOURCE[self._slot]
        self._slot ^= 1
        if source:
            mu.mem_write(source, packed)
        # The real 0x7B9394 publisher takes R and the descriptor. R+0x33C
        # supplies unrelated control bytes; R+0x350/+0x354 supply pointer/enable.
        meta = bytes(range(0x21, 0x34))
        mu.mem_write(self.RUNTIME + 0x33C, meta)
        mu.mem_write(self.RUNTIME + 0x350, struct.pack('<IB', source, bool(enabled)))
        # Ordinary 0xB73C24 call arguments: debug/output pointers and both
        # stacked args are zero. The wrapper picks bank 0 or 2 via ctx+0x660.
        mu.mem_write(self.CTX + 0x660, bytes([bool(alternate_bank)]))
        banks = [self.DECOY, self.DECOY]
        banks[bool(alternate_bank)] = self.TARGET if target_present else 0
        for offset, base in zip((0x184, 0x194), banks):
            mu.mem_write(self.CTX + offset, struct.pack('<I', base))
        mu.mem_write(self.STACK, bytes(8))

        publish = [(self.DESC + i, 1, v) for i, v in enumerate(meta)]
        publish += [(self.DESC + 0x18, 1, int(bool(enabled))),
                    (self.DESC + 0x14, 4, source)]
        expected_meta = dict(zip(META_OFFSETS, meta[:2] + meta[3:]))
        copy = target_present and enabled and source != 0
        expected_writes, expected_copies = [], []
        if copy:
            i = 0
            for offset, count in SEGMENTS:
                size = 4 * count
                expected_copies.append((self.TARGET + offset, source + i, size))
                expected_writes.extend((offset + j, word)
                                       for j, (word,) in zip(range(0, size, 4),
                                                            struct.iter_unpack('<I', packed[i:i+size])))
                i += size
            assert i == PACKED_BYTES
        published, data_writes, copies, controls, handshake, locks = [], [], [], {}, [], []

        def code(vm, pc, size, _):
            assert any(lo <= pc and pc + size <= hi for lo, hi in CODE) or pc in (LOCK, UNLOCK), hex(pc)
            if pc == 0x6750C0:
                copies.append(tuple(vm.reg_read(r) for r in (
                    arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2)))
            elif pc in (LOCK, UNLOCK):
                locks.append((pc, len(data_writes), tuple(handshake)))

        def write(vm, _access, addr, size, value, _):
            pc = vm.reg_read(arm.UC_ARM_REG_PC)
            if 0x7B9394 <= pc < 0x7B9416:
                published.append((addr, size, value))
            elif self.STACK - 0x64 <= addr and addr + size <= self.STACK:
                pass  # Saved registers and locals in the replay stack.
            else:
                offset = addr - self.TARGET
                assert 0 <= offset <= self.APERTURE - 4 and size == 4 and offset % 4 == 0, (hex(pc), hex(addr), size)
                if 0x7E72D6 <= pc < 0x7E736A:
                    assert offset in expected_meta and offset not in controls, (hex(pc), hex(addr))
                    controls[offset] = value
                elif pc in (0x7E737E, 0x7E741A):
                    assert offset == 0xAD40
                    handshake.append(value)
                else:
                    assert 0x6750C0 <= pc < 0x675158, (hex(pc), hex(addr))
                    data_writes.append((offset, value & 0xFFFFFFFF))

        hooks = [mu.hook_add(uc.UC_HOOK_CODE, code), mu.hook_add(uc.UC_HOOK_MEM_WRITE, write)]
        try:
            self._call(0x7B9394, self.DESC, self.RUNTIME)
            self._call(0x48481C, self.CTX, self.OTHER, self.PARAM, self.DESC)
        finally:
            for hook in hooks:
                mu.hook_del(hook)
        assert published == publish
        assert copies == expected_copies and data_writes == expected_writes
        assert controls == (expected_meta if target_present else {})
        assert handshake == ([1, 0] if copy else [])
        assert locks == ([(LOCK, 0, (1,)), (UNLOCK, WORDS, (1,))] if copy else [])
        for offset, word in (*controls.items(), *expected_writes):
            struct.pack_into('<I', self._image, offset, word)
        if copy:
            struct.pack_into('<I', self._image, 0xAD40, 0)
        assert mu.mem_read(self.TARGET, self.APERTURE) == self._image
        assert mu.mem_read(self.DECOY, self.APERTURE) == bytes(self.APERTURE)
        return b''.join(mu.mem_read(self.TARGET + offset, 4 * count)
                        for offset, count in SEGMENTS)


def _real_inputs():
    """Pack authenticated A7M4 live grids with the previously checked permutation.

    This is a host input fixture, using the same independent packing oracle as
    FactoryGridWork. It does not run an EVF producer or inject one VM into another.
    """
    import sys

    sys.path.insert(0, str(ROOT.parent / 'sony-a7m4-custom-firmware/training/source'))
    import look_v2

    a7_stock = Path(str(STOCK).replace('a9m3_fw', 'a7m4_fw'))
    with a7_stock.open('rb') as f:
        f.seek(0xC75FA4)
        table = f.read(2 * WORDS)
    with STOCK.open('rb') as f:
        f.seek(0x1160D1C - BASE)
        assert f.read(2 * WORDS) == table
    assert hashlib.sha256(table).hexdigest() == '7073168e25aad9fbb9c6924dad4ebdbd1ac187a7807ebdabbc04bfb47bb49bc1'
    order = struct.unpack('<405H', table)
    assert sorted(order) == list(range(WORDS))
    for name, sha in (
        ('acros', 'ffd83376abc31fcbe1d67241064db69af0f36e631ea81e4b0dd3ea6c5eda3dff'),
        ('velvia', '1622a5110557acfd83de60d9069f23c1b412e4173491622af7ab7be56b272baa'),
    ):
        raw = (ROOT / 'build/a7m4-public-looks' / f'filters_fuji_{name}.json').read_bytes()
        assert hashlib.sha256(raw).hexdigest() == sha
        grids = look_v2.compile_native(json.loads(raw))['grids']
        assert grids['live'] == grids['photo']  # These inputs cannot identify a producer branch.
        values = struct.unpack('<1215b', grids['live'])
        words = [0] * WORDS
        for i, j in enumerate(order):
            hi, mid, lo = (values[i + plane * WORDS] & 127 for plane in range(3))
            words[j] = ((hi << 20) | (mid << 10) | lo) << 2
        yield struct.pack('<405I', *words)


def main():
    vm = FactoryEvfGridTransfer()
    a, b = _real_inputs()
    assert a != b
    # Same native destination across A -> B. Zero, null source and null
    # selected target all retain the B grid.
    assert vm.transfer(a) == a
    assert vm.transfer(b) == b
    assert vm.transfer(a, enabled=False) == b
    assert vm.transfer(None) == b
    assert vm.transfer(a, target_present=False) == b
    # Unique words expose swaps, repeated reads, missing writes and segment gaps
    # even where real packed grids contain equal neighboring words.
    unique = struct.pack('<405I', *(0xA5C00000 | i for i in range(WORDS)))
    assert vm.transfer(unique, alternate_bank=True) == unique
    assert vm.transfer(a) == a
    print('PASS: authentic ACROS -> Velvia; 405 native writes in eight segments; '
          'disabled/null source/null target retain B; bank selection and write bounds')


if __name__ == '__main__':
    main()
