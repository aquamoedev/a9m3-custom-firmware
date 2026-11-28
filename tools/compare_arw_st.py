"""Compare named Standard and selected A9M3 RAW metadata to the 4.00 template.

Reads only ordinary local ARW files; emits no pixels, serial numbers or EXIF
location. Named Standard, selected SR2, and the camera's final JPEG are three
different observations. The file contains 128 Gamma knots, not all 129.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CANDIDATES = ROOT / 'docs/cn2-mode0-color-candidates.json'
WIDTHS = (32, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768)
KNOTS = (*range(127), 128)
CC_ORDER = (3, 0, 1, 2, 7, 4, 5, 6)
CC_SCALES = (1, 1, 1, 1, 2, 2, 2, 2)


def vector(tags, key, kind, count):
    actual_type, values, _ = tags[key]
    if actual_type != kind or len(values) != count:
        raise ValueError(f'unexpected SR2 field {key:#x}: type {actual_type}, length {len(values)}')
    return values


def fields(tags):
    # The third item in the reader's TIFF tuple is only the inline value
    # or file offset. Use the typed values after the reader follows it.
    packed = vector(tags, 0x780f, 7, 276)
    return dict(cc1=[vector(tags, k, 8, 8) for k in (0x7842, 0x7844, 0x7845)],
                matrix9=vector(tags, 0x7800, 8, 9),
                matrix96=list(struct.unpack_from('<96h', bytes(packed), 24)),
                gamma_x=vector(tags, 0x7805, 9, 128), gamma_y=vector(tags, 0x7806, 9, 128))


def observe(path):
    sys.path.insert(0, str(ROOT.parent / 'sony-a7m4-custom-firmware/training/third_party/sonylook'))
    import sr2
    buf = sr2.file_bytes(str(path))
    if buf[:4] != b'II\x2a\x00':
        raise ValueError('expected little-endian Sony ARW')
    header = sr2.ifd(buf, struct.unpack_from('<I', buf, 4)[0])
    model, software = header[0x110][1], header[0x131][1]
    if model != 'ILCE-9M3':
        raise ValueError(f'expected ILCE-9M3, got {model!r}')
    block, base, selected = sr2.sr2_block(str(path))
    presets = {}
    if selected[0x74c0][0] != 4:
        raise ValueError('unexpected preset directory')
    for offset in selected[0x74c0][1]:
        if not base <= offset < base+len(block):
            raise ValueError('preset offset outside SR2 block')
        preset = sr2.ifd(block, offset, base=base)
        name = preset[0x7770][1]
        if name in presets:
            raise ValueError(f'duplicate preset {name!r}')
        presets[name] = preset
    return dict(sha256=hashlib.sha256(buf).hexdigest(), bytes=len(buf), model=model,
                software=software, selected_name=selected[0x7770][1]), {
                    'named_standard': fields(presets['Standard']), 'selected': fields(selected)}


def count_equal(a, b):
    return sum(x == y for x, y in zip(a, b, strict=True))


def expected_axis(divisions):
    x = [0]
    for width, e in zip(WIDTHS, divisions, strict=True):
        start = x[-1]
        x.extend(min(65535, start + n * (width >> e)) for n in range(1, (1 << e) + 1))
    if len(x) != 129 or x[-1] != 65535:
        raise ValueError('invalid candidate knot axis')
    return x


def compare(raw, candidate):
    cc = sum(count_equal(obs, [row[j]*scale for j, scale in zip(CC_ORDER, CC_SCALES)])
             for obs, row in zip(raw['cc1'], candidate['cc1'], strict=True))
    nine = raw['matrix9']
    d = [sum(nine[k:k+3]) for k in (0, 3, 6)]
    groups, first = [], []
    for bank in candidate['block13']:
        terms = [4 * bank[g ^ 1][c] for c in range(6) for g in range(16)]
        groups.append(count_equal(raw['matrix96'], terms))
        a,b,c,e,f,g = bank[0]
        first.append(count_equal(nine, [d[0]+a+b,-a,-b,-c,d[1]+c+e,-e,-f,-g,d[2]+f+g]))
    curves = {}
    for curve in candidate['gamma']:
        xs = expected_axis(curve['divisions'])
        expected = [(32 * xs[i], 2 * curve['y'][i]) for i in KNOTS]
        curves[f"{curve['row']}/{curve['column']}"] = count_equal(
            zip(raw['gamma_x'], raw['gamma_y'], strict=True), expected)
    return {'cc1_of_24':cc, 'matrix_terms_of_96_by_endpoint':groups,
            'group0_of_9_by_endpoint':first, 'observed_group0_row_sums':d,
            'gamma_xy_of_128_by_row_column':curves}


def audit(paths):
    candidate = json.loads(CANDIDATES.read_text(encoding='utf-8'))
    observations, files = {}, []
    for path in paths:
        owner, records = observe(path)
        for role, data in records.items():
            encoded = json.dumps(data, sort_keys=True, separators=(',', ':')).encode('ascii')
            uid = hashlib.sha256(encoded).hexdigest()
            observations.setdefault(uid, {'fields':data, 'match':compare(data, candidate)})
            owner[role] = uid
        files.append(owner)
    return {'schema':'a9m3-photo-sr2-reference/1', 'inputs':files, 'observations':observations}


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('arw', nargs='+', type=Path)
    cli.add_argument('--output', type=Path, help='new JSON file; default prints the comparisons')
    args = cli.parse_args()
    result = audit(args.arw)
    if args.output:
        with args.output.open('x', encoding='utf-8') as out:
            json.dump(result, out, ensure_ascii=False, separators=(',', ':'))
            out.write('\n')
    else:
        for f in result['inputs']:
            print(f['sha256'], f['software'], f['selected_name'])
            for role in ('named_standard', 'selected'):
                print(role, json.dumps(result['observations'][f[role]]['match']))
