"""Compare two trial fixed photo references, including factory null-column fallback.

The stock request, test bank and PQD work slices are distinct replays. This
does not establish which request represents factory-reset ST or assign an
exposure to a recipe. Non-photo-Gamma reference data are synthetic.
"""
import hashlib
import json
import struct

from factory_photo_gamma_request import PhotoGammaRequest, ROW0_FIRST, ROW0_LAST, ROW10_LAST, WORK
from test_calibrated_strength import exercise, expected_gamma, synthetic_data
from test_factory_gamma_work import FactoryWork, ROOT


def collect(vm, row):
    samples = []
    for col in range(7):
        empty = row == 10 and col < 6
        ptr, tail = ((ROW10_LAST,122368) if row == 10 and col == 6 else
                     (ROW0_LAST,130946) if empty or col == 6 else (ROW0_FIRST,131001))
        vm.replay(1, 1, int(row == 0), 1, col, (int(row == 10),row,col,ptr,tail), empty=empty)
        samples.append(tuple(list(struct.unpack(fmt,vm.mu.mem_read(WORK+off,struct.calcsize(fmt))))
                             for off,fmt in ((0x25c,'<129I'),(0x22c,'<12I'),(0x46c,'<2I'))))
    return samples


def main():
    raw = (ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == 'ffd83376abc31fcbe1d67241064db69af0f36e631ea81e4b0dd3ea6c5eda3dff'
    doc = json.loads(raw)
    stock, consumer = PhotoGammaRequest(), FactoryWork()
    outputs = {}
    for row in (0,10):
        refs = collect(stock,row)
        data = synthetic_data(doc)
        data.update(photo_gamma_y=[r[0] for r in refs], photo_divisions=[r[1] for r in refs])
        data['gamma_input_bounds'][:7] = [r[2] for r in refs]

        def read(peer, _bank_ptr, marker, strength):
            seven = bytes(peer.mu.mem_read(peer.syms['a9clut_gamma_table'] + 28*(52+2*(marker-0xc0)),28))
            consumer.mu.mem_write(consumer.TEST_TABLE,seven)
            for col,ptr in enumerate(struct.unpack('<7I',seven)):
                authored = doc['parameters']['photo']['gamma']['records'][col]
                expected = expected_gamma(authored,*refs[col][:2],strength)
                consumer.import_record(ptr,bytes(peer.mu.mem_read(ptr,576)))
                consumer.run(consumer.TEST_TABLE,col,consumer.PHOTO,ptr,struct.pack('<129I',*expected),
                             authored[516:528])
                outputs[row,strength,col] = struct.unpack('<129I',consumer.mu.mem_read(consumer.PHOTO+0x25c,516))

        exercise(raw,data,inspect_resident=read)
    for s in range(10,101,10):
        diffs = [sum(a != b for a,b in zip(outputs[0,s,c],outputs[10,s,c],strict=True)) for c in range(7)]
        print(f'{s:3}%: differing samples per photo column {diffs}',flush=True)
        assert diffs == [128 if s < 100 else 0]*7
    assert [outputs[r,50,c][-1] for r in (0,10) for c in (0,6)] == [130973,130945,130945,126656]


if __name__ == '__main__':
    main()
