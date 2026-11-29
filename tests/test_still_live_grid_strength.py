"""Follow imported signed grid components through packing at all ten strengths.

The tag selecting photo/live and the formatter context are fixture inputs.
Non-grid calibration is synthetic. This is not an EVF frame or a JPEG.
"""
import ctypes
import hashlib
import json
import struct

from factory_grid_work import FactoryGridWork
from factory_evf_grid_transfer import FactoryEvfGridTransfer
from test_calibrated_strength import ap, blend, exercise, synthetic_data
from test_photo_task_binding import FILES, ROOT


def scaled_grid(grid, strength):
    return [[[[blend(0, v, strength) for v in row] for row in plane]
             for plane in channel] for channel in grid]


def packed_outputs(raw):
    doc = json.loads(raw)
    packer = None
    outputs = {}

    def inspect(peer, address, marker, strength):
        nonlocal packer
        if packer is None:
            packer = FactoryGridWork(peer)
        # Separate storage from the native packer's fixtures.
        args = peer.SCRATCH + 0x12000
        header, descriptor = args + 0x100, args + 0x200
        for branch, tag in [('photo', 1), ('live', 0)]:
            peer.mu.mem_write(args, struct.pack('<II', header, descriptor))
            peer.mu.mem_write(header, bytes([0, tag]))
            peer.call(peer.syms['a9clut_cp_set_custom_grid'], args, descriptor, marker)
            src, enabled, copied = struct.unpack('<IBB', peer.mu.mem_read(descriptor + 0x184, 6))
            offset = getattr(ap.m1.BankPayload, branch + '_grid').offset
            assert (src, enabled, copied) == (address + offset, 1, 1)
            expected = scaled_grid(doc['parameters']['grid'][branch], strength)
            outputs[branch, strength] = packer.run(args, src, expected)
        dest = peer.SCRATCH + 0x14000
        fn = peer.syms['a9clut_prepare_live_grid']
        guard = bytes(range(16))
        peer.mu.mem_write(dest-16, guard + bytes([0x55])*1620 + guard)
        assert peer.call(fn, address, dest, 405) == 1
        actual = bytes(peer.mu.mem_read(dest, 1620))
        assert bytes(peer.mu.mem_read(dest-16, 1652)) == guard + outputs['live', strength] + guard
        outputs['live', strength] = actual
        if strength == 10:
            copy = peer.SCRATCH + 0xe000
            bank = bytes(peer.mu.mem_read(address, ctypes.sizeof(ap.m1.BankPayload)))
            peer.mu.mem_write(copy, bank)
            assert peer.call(fn, copy, copy, 405) == 0xffffffff
            assert bytes(peer.mu.mem_read(copy, len(bank))) == bank
            untouched = bytes([0xa5]) * 1620
            peer.mu.mem_write(dest, untouched)
            assert peer.call(fn, copy, dest, 404) == 0xffffffff
            peer.mu.mem_write(copy + ap.m1.BankPayload.live_grid.offset + 1214, b'\x7f')
            assert peer.call(fn, copy, dest, 405) == 0xffffffff
            peer.mu.mem_write(copy + ap.m1.BankPayload.has_grid.offset, b'\0')
            assert peer.call(fn, copy, dest, 405) == 0
            assert bytes(peer.mu.mem_read(dest-16, 1652)) == guard + untouched + guard
    exercise(raw, synthetic_data(doc), inspect_resident=inspect)
    return outputs


def main():
    raws = {}
    for name, digest in FILES.items():
        raw = (ROOT / 'build/a7m4-public-looks' / f'filters_fuji_{name}.json').read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest
        raws[name] = raw
    # Neither stock file alone can catch an accidental photo/live swap.
    for raw in raws.values():
        g = json.loads(raw)['parameters']['grid']
        assert g['photo'] == g['live']
    originals = {name: packed_outputs(raw) for name, raw in raws.items()}
    split = json.loads(raws['acros'])
    split['id'] = 'dad79163-d3a7-4651-831b-517adbb8d82e'
    split['name'] = 'Offline split-grid control'
    split['parameters']['grid']['live'] = json.loads(raws['velvia'])['parameters']['grid']['live']
    split['payload_sha256'] = ap.m1.look_v2.runtime_hash(split)
    mixed = packed_outputs(json.dumps(split, ensure_ascii=False, separators=(',', ':')).encode())
    consumer = FactoryEvfGridTransfer()
    for s in range(10, 101, 10):
        assert mixed['photo', s] == originals['acros']['photo', s]
        assert mixed['live', s] == originals['velvia']['live', s]
        assert mixed['photo', s] != mixed['live', s]
        # Supply the packed buffer at the consumer boundary. Reuse the target
        # across both switches; the native production link is not exercised.
        assert consumer.transfer(originals['acros']['live', s]) == mixed['photo', s]
        assert consumer.transfer(mixed['live', s]) == originals['velvia']['live', s]
        assert consumer.transfer(None) == mixed['live', s]
    assert all(len({mixed[b, s] for s in range(10, 101, 10)}) == 10 for b in ('photo','live'))
    print('[PASS] ACROS/Velvia and split control: 405 packed words per branch at each strength; '
          'live words read back across the eight target segments')


if __name__ == '__main__':
    main()
