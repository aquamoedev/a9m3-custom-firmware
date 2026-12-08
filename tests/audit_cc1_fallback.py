"""Compare the candidate's photo CC1 output with the stock 4.00 selector."""
import argparse
import struct
from pathlib import Path

from factory_sr2_cc1_fields import BANK, checked
from factory_still_color_base import CN2_SHA256, CP_SHA256, CP_VA_BASE, STOCK_CP, TEMPLATE
from test_evf_selected_gamma import component_modules
from test_photo_look_apply import cp


def run(folder):
    c, _ = component_modules(folder)
    stock = checked(STOCK_CP, CP_SHA256)
    candidate = (folder / 'cp/cpapp-b.bin').read_bytes()
    cn2 = checked(TEMPLATE, CN2_SHA256)
    h = cp.CpUnicornHarness(*c, synthetic_gamma=True)
    h.call(h.syms['a9clut_cp_boot_init'])
    for addr in (0x7AB8BC, 0x7AB992):
        del h.stubs[addr]
    for page, size in ((0x0182F000, 0x5000), (0x01B4F000, 0x1000)):
        h.mu.mem_map(page, size)
    for va, offset, size in ((0x0182F150, 0x1CCB90, 0x1200), (BANK, 0x1CDD94, 0x2000),
                             (0x01B4F07E, 0x1CFD98, 0x300), (0x01832350, 0x1D1CB4, 0x400)):
        h.mu.mem_write(va, cn2[offset:offset + size])
    ctx, out = h.SCRATCH + 0x4000, h.SCRATCH + 0x2000
    h.mu.mem_write(ctx, struct.pack('<III', ctx+0x100, ctx+0x500, ctx+0x900))

    def select(blob, style, fill):
        for start, end in ((0x7AB8B4, 0x7ABA1A), (0x7A8ECC, 0x7A8F16)):
            h.mu.mem_write(start, blob[start-CP_VA_BASE:end-CP_VA_BASE])
            h.mu.ctl_remove_cache(start, end)
        guard = bytes([fill]) * 8
        h.mu.mem_write(out-8, bytes([fill]) * 64)
        h.call(0x7AB8B4, out, style, ctx)
        buf = bytes(h.mu.mem_read(out-8, 64))
        assert buf[:8] == buf[-8:] == guard
        return buf[8:-8]

    for style in (0, 0x13, 0xC0, 0xFE):
        ref = 0 if style >= 0xC0 else style
        for fill in (0x55, 0xAA):
            expected = select(stock, ref, fill)
            result = select(candidate, style, fill)
            assert result == expected, (hex(style), result.hex(), expected.hex())
        print(f'CC1 {style:#04x}: matches stock {ref:#04x} for both 48-byte buffers')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    run(parser.parse_args().folder)
