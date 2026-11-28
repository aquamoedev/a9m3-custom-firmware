"""Photo strength arithmetic against numeric fields taken from actual A9M3 RAWs.

Missing branches are supplied by the existing test-only template hypothesis.
The RAW's named Standard record is not the selected look, or a JPEG capture.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

from test_calibrated_strength import blend, candidate_data, exercise

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import compare_arw_st as arw

SOURCE_SHA = (
    '6645e8038b9f2c92ab8e27c8fc2258b23d2f99b397ea2e256ce35bddfa9a2078',
    '3d9da593a027bdbf31589eb950b04be7ce3f3dc6105ca339c5b7702ffa7fefdd',
)


def measured():
    receipt = json.loads((ROOT/'docs/photo-st-sr2-observations.json').read_text(encoding='utf-8'))
    files, observations = receipt['inputs'], receipt['observations']
    assert tuple(f['sha256'] for f in files) == SOURCE_SHA
    for f in files:
        assert (f['model'],f['software'],f['selected_name']) == ('ILCE-9M3','ILCE-9M3 v1.00','Neutral')
        assert f['named_standard'] != f['selected']
    assert files[0]['named_standard'] == files[1]['named_standard']
    candidate = json.loads(arw.CANDIDATES.read_text(encoding='utf-8'))
    for uid, record in observations.items():
        data = record['fields']
        assert hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest() == uid
        assert arw.compare(data, candidate) == record['match']
    std = observations[files[0]['named_standard']]
    counts = std['match']
    assert counts['cc1_of_24'] == 24
    assert counts['matrix_terms_of_96_by_endpoint'] == [3,96,2]
    assert counts['group0_of_9_by_endpoint'][1] == 9 and counts['observed_group0_row_sums'] == [1024]*3
    assert counts['gamma_xy_of_128_by_row_column'] == {'0/0':1,'0/6':128,'10/6':1}
    for f in files:
        other = observations[f['selected']]
        assert other['match']['gamma_xy_of_128_by_row_column']['0/6'] == 128
        assert other['match']['cc1_of_24'] != 24 and 96 not in other['match']['matrix_terms_of_96_by_endpoint']
    return receipt,std['fields']


def in_native_units(raw, scale):
    assert raw % scale == 0
    return raw // scale


def verify_bank(raw, strength, bank, photo):
    # Work from the measured tagged order and scaling, separately from the CP
    # build's ST reference. Round in native units, before scaling for SR2.
    for r,row in enumerate(raw['cc1']):
        for i,(j,scale) in enumerate(zip(arw.CC_ORDER,arw.CC_SCALES)):
            target = photo['coefficients']['values'][r][j]
            assert bank.photo_cc1[8*r+j] == blend(in_native_units(row[i],scale), target, strength)
    target = photo['matrices']['values'][1]
    for g in range(16):
        for c in range(6):
            weak = in_native_units(raw['matrix96'][16*c+(g^1)], 4)
            assert bank.photo_blk13[96+6*g+c] == blend(weak,target[g][c],strength)
    authored = bytes(photo['gamma']['records'][6])
    axis = arw.expected_axis(authored[516:528])
    result = struct.unpack_from('<129I', bytes(bank.photo_gamma[6]))
    # No interpolation guess for the missing penultimate sensor knot.
    for k,i in enumerate(arw.KNOTS):
        assert raw['gamma_x'][k] == 32*axis[i]
        target, = struct.unpack_from('<I',authored,4*i)
        assert result[i] == blend(in_native_units(raw['gamma_y'][k],2),target,strength)


if __name__ == '__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--sources',type=Path,nargs=2,metavar=('ARW_7360','ARW_7364'),
                     help='regenerate and compare the observations from both complete original files')
    args=cli.parse_args()
    receipt,raw=measured()
    if args.sources:
        assert arw.audit(args.sources) == receipt
    for name in ('acros','velvia'):
        path=ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json'
        exercise(path.read_bytes(),candidate_data(),observe_bank=lambda s,b,p:verify_bank(raw,s,b,p))
        print(f'[PASS] {name}: 10 strengths vs A9M3 named Standard: 24 CC1, 96 endpoint-1 terms, 128 photo Gamma knots')
