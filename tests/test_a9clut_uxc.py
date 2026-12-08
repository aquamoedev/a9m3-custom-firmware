"""Round-trip all original records and all menu strings in memory; no image build."""
import struct
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_a9m3_combined as b


def records(raw):
    count, rem = divmod(struct.unpack_from('<I', raw, 12)[0], 0x1001)
    assert rem == 0
    start = (16 + count * 2 + 3) & ~3
    by_id = {}
    for i, (word,) in enumerate(struct.iter_unpack('<H', raw[16:16+2*count])):
        if word == 0xffff: continue
        pos = start + 4 * word
        sid, = struct.unpack_from('<I', raw, pos)
        assert sid == 0x1e00a000 + i
        by_id[sid] = raw[pos+4:raw.index(bytes(1), pos+4)]
    return by_id


def main():
    banks = [p for p in b.STOCK_APP_DIR.glob('string_*_*.uxc')
             if p.name.endswith(('_horizontal.uxc', '_vertical.uxc'))]
    assert len(banks) == 68
    for p in banks:
        raw = p.read_bytes(); expected = records(raw)
        zh = 'chinese' in p.name
        for sid, cn, en in b.UXC_STRINGS_ALL:
            assert sid not in expected
            if p.name == 'string_thai_vertical.uxc': en = b.UXC_SHORT_EN.get(sid & 0xffff, en)
            expected[sid] = (cn if zh else en).encode('utf-8')
        assert records(b.patch_uxc_bank(raw, zh)) == expected, p.name
    print('PASS: 68 banks preserve every stock string and resolve every new menu and error ID')


if __name__ == '__main__': main()
