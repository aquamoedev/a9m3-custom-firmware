"""Exercise both processor programs with known synthetic ST values. No stock image I/O.

The release builder has no switch for this source. The fixture is emitted only
in a temporary directory and linked into an emulator-only CP executable.
"""
import ctypes
from pathlib import Path
import struct
import tempfile

from test_photo_look_apply import APWithCP, ap, cp


def blend(a, b, s):
    v = a * (100 - s) + b * s
    return ((abs(v) + 50) // 100) * (-1 if v < 0 else 1)


def reference(branch, row=0):
    seed = 27 if branch == 'photo' else -13
    return ([seed + (i % 9) for i in range(24)],
            [seed - (i % 37) for i in range(288)],
            [i * (811 + seed + row) for i in range(129)])


def initializer(x):
    return str(x) if isinstance(x, int) else '{' + ','.join(initializer(v) for v in x) + '}'


def main():
    doc = ap.m1.make_valid_look(with_grid=True)
    branches = doc['parameters']
    data = {}
    for branch in ('photo','live'):
        cc1, matrix, _ = reference(branch)
        records = branches[branch]['gamma']['records']
        ys = [reference(branch,i)[2] for i in range(len(records))]
        div = [r[516:528] for r in records]
        data[branch+'_cc1'] = cc1; data[branch+'_blk13'] = matrix
        data[branch+'_gamma_y'] = ys if branch == 'photo' else ys[0]
        data[branch+'_divisions'] = div if branch == 'photo' else div[0]
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        sample = root/'synthetic_st.c'
        sample.write_text('#include "cp_engine.h"\nstatic const a9clut_st_baseline data={\n'
                          + ',\n'.join('.'+k+'='+initializer(v) for k,v in data.items())
                          + '};\nconst a9clut_st_baseline *const a9clut_cp_fixed_st=&data;\n',
                          encoding='ascii')
        cp_elf = cp.inspect_elf(cp.build_cp_elf(root, st_source=sample))
        host = APWithCP(*ap.parse_ap_elf(ap.build_ap_m3_elf(root)), 0x10000000,
                        {'01.json':ap.m1.look_v2.encode(doc)})
        peer = host.peer = cp.CpUnicornHarness(*cp_elf, synthetic_gamma=True)
        peer.call(peer.syms['a9clut_cp_boot_init'])
        assert host.request(ap.REQ_SCAN) == host.request(ap.REQ_IMPORT,0) == 0
        Bank = ap.m1.BankPayload
        identities = {}
        for strength in range(10,101,10):
            settings = host.scratch+0x2100
            host.mu.mem_write(settings, struct.pack('<8hHH', *([0]*8), strength, 0))
            host.rpc_log.clear()
            assert host.request(ap.REQ_COMMIT,0,0,settings) == 0, ('complete test reference',strength)
            assert cp.OP_COMMIT in host.rpc_log
            status, bank, marker, gen = peer.send_rpc(cp.OP_STATUS,530)
            assert status == 0 and marker == 0xc0 + bank and gen
            identities[strength] = (bank,gen)
            row = 52 + 2*bank
            table = peer.syms['a9clut_gamma_table'] + row*28
            first, = struct.unpack('<I',peer.mu.mem_read(table,4))
            payload = Bank.from_buffer_copy(peer.mu.mem_read(first-Bank.photo_gamma.offset,ctypes.sizeof(Bank)))
            assert payload.strength == strength and payload.has_grid
            for branch, r in (('photo',row),('live',row+1)):
                part = branches[branch]
                for field,key in (('cc1','coefficients'),('blk13','matrices')):
                    values = ap.m1.look_v2.flatten(part[key]['values'])
                    expected = [blend(a,b,strength) for a,b in zip(data[branch+'_'+field],values,strict=True)]
                    assert list(getattr(payload,branch+'_'+field)) == expected
                grid = ap.m1.look_v2.flatten(branches['grid'][branch])
                assert list(getattr(payload,branch+'_grid')) == [blend(0,v,strength) for v in grid]
                for c, original in enumerate(part['gamma']['records']):
                    ptr, = struct.unpack('<I',peer.mu.mem_read(peer.syms['a9clut_gamma_table']+4*(7*r+c),4))
                    out = bytes(peer.mu.mem_read(ptr,576))
                    vals = struct.unpack_from('<129I',bytes(original))
                    mixed = [blend(a,b,strength) for a,b in zip(reference(branch,c)[2],vals,strict=True)]
                    expected = bytearray(original) + bytearray(struct.pack('<I',2))
                    struct.pack_into('<129I',expected,0,*mixed)
                    struct.pack_into('<I',expected,0x220,mixed[-1])
                    assert out == expected, (branch,c,strength)
        assert len(set(identities.values())) == 10
        for strength in (10,50,100):
            host.mu.mem_write(settings, struct.pack('<8hHH', *([0]*8), strength, 0))
            host.rpc_log.clear()
            assert host.request(ap.REQ_PREVIEW,0,0,settings) == 0 and host.rpc_log == [cp.OP_SELECT]
            _,bank,_,gen = peer.send_rpc(cp.OP_STATUS,531)
            assert (bank,gen) == identities[strength]
    print('[PASS] Synthetic reference: ARM CP publishes all ten strengths via AP; both sets of terms, grids and all eight Gamma records match independent integer results')


if __name__ == '__main__':
    main()
