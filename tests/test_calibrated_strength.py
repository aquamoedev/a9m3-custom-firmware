"""Exercise both processor programs with a synthetic reference or a mode-0 hypothesis. No stock image I/O.

The release builder has no switch for this source. The fixture is emitted only
in a temporary directory and linked into an emulator-only CP executable.
"""
import argparse
from bisect import bisect_left
import ctypes
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import struct
import tempfile

from test_photo_look_apply import APWithCP, ap, cp


def blend(a, b, s):
    v = a * (100 - s) + b * s
    return ((abs(v) + 50) // 100) * (-1 if v < 0 else 1)


def matrix_oracle(reference, target, s):
    # Enumerate both nearest integer choices when a tie makes independent
    # rounding leave the admissible domain. Keep the first term on ties.
    from itertools import product
    out = []
    for i in range(0,len(reference),2):
        nums = [a*(100-s) + b*s for a,b in zip(reference[i:i+2],target[i:i+2],strict=True)]
        preferred = tuple(blend(a,b,s) for a,b in zip(reference[i:i+2],target[i:i+2],strict=True))
        candidates = product(*[set((n//100, -(-n//100))) for n in nums])
        feasible = [v for v in candidates if sum(v)+1024 >= -32768 and sum(v)+2048 <= 32767]
        best = min(feasible, key=lambda v: (sum((100*t-n)**2 for t,n in zip(v,nums)),
                                            v[0] != preferred[0], v[1] != preferred[1]))
        out.extend(best)
    return out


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
    data['gamma_input_bounds'] = [[y[-1], 0] for y in [*data['photo_gamma_y'], data['live_gamma_y']]]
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
                photo_divisions=[r['divisions'] for r in photo],live_divisions=live['divisions'],
                gamma_input_bounds=[r['input_bounds_220_224'] for r in [*photo, live]])


def cross_grid_data(doc):
    data = synthetic_data(doc)
    # Vary the calibration per column; the authored records stay untouched.
    for c, div in enumerate(data['photo_divisions']):
        i, j = ((5, 6), (2, 11), (0, 11))[c % 3]
        div[i], div[j] = div[j], div[i]
    d = data['live_divisions']
    d[0], d[11] = d[11], d[0]
    # Full-scale rise over the final native interval; last X is 65535.
    data['live_gamma_y'] = [0]*128 + [262143]
    data['gamma_input_bounds'][7] = [262143, 0]
    return data


def expected_gamma(curve, reference_y, reference_div, strength):
    # Independent rational oracle on the camera-look 16-bit brightness axis.
    axis = ap.m1.native_codec.gamma_x(list(reference_div))
    result = []
    for x, authored in zip(ap.m1.native_codec.gamma_x(curve[516:528]),
                           struct.unpack_from('<129I', bytes(curve)), strict=True):
        j = bisect_left(axis, x)
        if axis[j] == x:
            y = reference_y[j]
        else:
            y = reference_y[j-1] + Fraction((reference_y[j]-reference_y[j-1])*(x-axis[j-1]),
                                             axis[j]-axis[j-1])
        result.append((y*(100-strength) + authored*strength + 50)//100)
    return result


def exercise(raw, data, *, observe_bank=None, inspect_resident=None):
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
            frame = host.scratch+0x6200
            assert host.call('a9clut_ap_frame_look', frame)
            names = ('contrast','highlights','shadows','fade','saturation','sharpness','sharpness_range','clarity')
            scalar = tuple(blend(a,doc['defaults'][k],strength)
                           for a,k in zip((0,0,0,0,0,4,3,1),names,strict=True))
            assert struct.unpack('<QII8h32sII',host.mu.mem_read(frame,72)) == (
                gen,bank,marker,*scalar,bytes.fromhex(doc['payload_sha256']),strength,0)
            identities[strength] = (bank,gen)
            row = 52 + 2*bank
            table = peer.syms['a9clut_gamma_table'] + row*28
            first, = struct.unpack('<I',peer.mu.mem_read(table,4))
            payload = Bank.from_buffer_copy(peer.mu.mem_read(first-Bank.photo_gamma.offset,ctypes.sizeof(Bank)))
            if inspect_resident is not None:
                inspect_resident(peer, first-Bank.photo_gamma.offset, marker, strength)
            if observe_bank is not None:
                observe_bank(strength, payload, branches['photo'])
            assert payload.strength == strength and bool(payload.has_grid) == (branches['grid']['mode'] == 'custom')
            for branch, r in (('photo',row),('live',row+1)):
                part = branches[branch]
                for field,key in (('cc1','coefficients'),('blk13','matrices')):
                    values = list(ap.m1.look_v2.flatten(part[key]['values']))
                    ref_terms = data[branch+'_'+field]
                    expected = (matrix_oracle(ref_terms,values,strength) if key == 'matrices'
                                else [blend(a,b,strength) for a,b in zip(ref_terms,values,strict=True)])
                    assert list(getattr(payload,branch+'_'+field)) == expected
                    if key == 'matrices':
                        family = [[expected[i:i+6] for i in range(e,e+96,6)] for e in (0,96,192)]
                        assert list(map(list,payload.matrix_domain[int(branch=='live')])) == ap.m1.look_v2.matrix_domain(family)
                grid = ap.m1.look_v2.flatten(branches['grid'][branch]) if payload.has_grid else [0]*1215
                assert list(getattr(payload,branch+'_grid')) == [blend(0,v,strength) for v in grid]
                for c, original in enumerate(part['gamma']['records']):
                    ptr, = struct.unpack('<I',peer.mu.mem_read(peer.syms['a9clut_gamma_table']+4*(7*r+c),4))
                    out = bytes(peer.mu.mem_read(ptr,576))
                    ref = data['live_gamma_y'] if branch == 'live' else data['photo_gamma_y'][c]
                    ref_div = data['live_divisions'] if branch == 'live' else data['photo_divisions'][c]
                    mixed = expected_gamma(original, ref, ref_div, strength)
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
    data = cross_grid_data(doc)
    for branch in ('photo','live'):
        doc['parameters'][branch]['matrices']['values'][2][15][:4] = [15001,15718,-16901,-16891]
        data[branch+'_blk13'][-6:-2] = [15000,15719,-16900,-16892]
    # Make the JSON itself vary by ISO column as well, then use the upstream
    # encoder so this case covers SD import of a valid non-default grid.
    for c in (1,3,5):
        record = doc['parameters']['photo']['gamma']['records'][c]
        record[518], record[520] = record[520], record[518]
    doc['payload_sha256'] = ap.m1.look_v2.runtime_hash(doc)
    exercise(ap.m1.look_v2.encode(doc),data)
    print('[PASS] Different Gamma grids and both signed matrix bounds: all ten strengths match independent integer choices')
    if args.mode0_look:
        exercise(args.mode0_look.read_bytes(),candidate_data())
        print('[PASS] Mode-0 hypothesis only: ten strengths match independent integer results for '+args.mode0_look.name)


if __name__ == '__main__':
    main()
