"""Exercise both processor programs with a synthetic reference or a mode-0 hypothesis. No stock image I/O.

The release builder has no switch for this source. The fixture is emitted only
in a temporary directory and linked into an emulator-only CP executable.
"""
import argparse
import ctypes
import hashlib
import json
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


def synthetic_data(doc):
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
    return data


def candidate_data():
    path = Path(__file__).resolve().parents[1]/'docs/cn2-mode0-color-candidates.json'
    candidate = json.loads(path.read_text(encoding='utf-8'))
    assert candidate['kind'] == 'mode0-candidates-not-qualified-st'
    flatten = ap.m1.look_v2.flatten
    cc = list(flatten(candidate['cc1']))
    assert cc == [-238,-269,-184,-51,402,563,563,557,54,0,-140,-51,33,-60,0,-111,30,6,0,-67,0,-185,0,-189]
    mat = list(flatten(candidate['block13']))
    assert hashlib.sha256(struct.pack('<288h',*mat)).hexdigest() == '16b196fefcc2286c6aceab3ed901984bdc1f9102674dbc3e43528c3993214366'
    curves = {(r['row'], r['column']):r for r in candidate['gamma']}
    assert set(curves) == {(0,0),(0,6),(10,6)}
    for key,digest in [((0,0),'757e58f061b70c51529a8ecf9b020df00cb825db23777f379d7906e8655c74b1'),
                       ((0,6),'f9a61f8329b630a026d386c85b46194a2572e020db2491db6def06b96ac2b55b'),
                       ((10,6),'789a8918434958cce9d6e07718347e6351ffc5fbdf123fde47d219b2db72d0c3')]:
        assert hashlib.sha256(struct.pack('<129I',*curves[key]['y'])).hexdigest() == digest
        assert curves[key]['divisions'] == [0,0,1,2,3,4,5,4,3,4,4,3]
    # Hypothesis for an offline replay; neither this assignment nor this
    # JSON is an input to the camera build.
    photo = [curves[0,0]]*6 + [curves[0,6]]
    live = curves[10,6]
    return dict(photo_cc1=cc,live_cc1=cc,photo_blk13=mat,live_blk13=mat,
                photo_gamma_y=[r['y'] for r in photo],live_gamma_y=live['y'],
                photo_divisions=[r['divisions'] for r in photo],live_divisions=live['divisions'])


def exercise(raw, data):
    doc = json.loads(raw)
    branches = doc['parameters']
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        sample = root/'emulator_reference.c'
        sample.write_text('#include "cp_engine.h"\nstatic const a9clut_st_baseline data={\n'
                          + ',\n'.join('.'+k+'='+initializer(v) for k,v in data.items())
                          + '};\nconst a9clut_st_baseline *const a9clut_cp_fixed_st=&data;\n',
                          encoding='ascii')
        cp_elf = cp.inspect_elf(cp.build_cp_elf(root, st_source=sample))
        host = APWithCP(*ap.parse_ap_elf(ap.build_ap_m3_elf(root)), 0x10000000,
                        {'01.json':raw})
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
            assert payload.strength == strength and bool(payload.has_grid) == (branches['grid']['mode'] == 'custom')
            for branch, r in (('photo',row),('live',row+1)):
                part = branches[branch]
                for field,key in (('cc1','coefficients'),('blk13','matrices')):
                    values = ap.m1.look_v2.flatten(part[key]['values'])
                    expected = [blend(a,b,strength) for a,b in zip(data[branch+'_'+field],values,strict=True)]
                    assert list(getattr(payload,branch+'_'+field)) == expected
                grid = ap.m1.look_v2.flatten(branches['grid'][branch]) if payload.has_grid else [0]*1215
                assert list(getattr(payload,branch+'_grid')) == [blend(0,v,strength) for v in grid]
                for c, original in enumerate(part['gamma']['records']):
                    ptr, = struct.unpack('<I',peer.mu.mem_read(peer.syms['a9clut_gamma_table']+4*(7*r+c),4))
                    out = bytes(peer.mu.mem_read(ptr,576))
                    vals = struct.unpack_from('<129I',bytes(original))
                    ref = data['live_gamma_y'] if branch == 'live' else data['photo_gamma_y'][c]
                    mixed = [blend(a,b,strength) for a,b in zip(ref,vals,strict=True)]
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

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode0-look',type=Path,metavar='CAMERA_LOOK_JSON',
                        help='also test one look against an unqualified regional mode-0 hypothesis')
    args = parser.parse_args()
    doc = ap.m1.make_valid_look(with_grid=True)
    exercise(ap.m1.look_v2.encode(doc),synthetic_data(doc))
    print('[PASS] Synthetic reference: ten strengths; both sets of terms, grids and all eight Gamma records')
    if args.mode0_look:
        exercise(args.mode0_look.read_bytes(),candidate_data())
        print('[PASS] Mode-0 hypothesis only: ten strengths match independent integer results for '+args.mode0_look.name)


if __name__ == '__main__':
    main()
