"""Compare A7M4's declared LUT owner sites with a hash-bound A9M3 CP and existing native replay.

A7M4 input is a layout manifest, not executed firmware. A9M3's nine writes run on factory
bytes in a simulated ordinary 0x4063 batch; the packaging checks below are byte comparisons.
No claim of runtime installation, sensor timing, JPEG output or equivalent code addresses.
"""
import argparse
import hashlib
import json
from pathlib import Path
from factory_still_batch_receive import BASE, COLORS, FactoryStillBatchReceive, _example_packet


def audit(folder):
    root = Path(__file__).resolve().parents[2]
    reference = root/'sony-a7m4-custom-firmware/methods/08-custom-lut/reference-layout.json'
    ref = json.loads(reference.read_text(encoding='utf-8'))
    assert ref['model'] == 'ILCE-7M4'
    owners = {}
    for row in ref['CP_changes']:
        reason = row['reason']
        if reason.startswith('Native nine-message owner '):
            cmd = int(reason.split()[-1], 16)
            assert cmd not in owners and row['bytes'] == 4
            owners[cmd] = row['VA']
    assert owners.keys() == {cmd for _,cmd,*_ in COLORS}
    meta = json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))
    target = (folder/'cp/cpapp-b.bin').read_bytes()
    assert meta['target'] == 'ILCE-9M3 4.00'
    assert hashlib.sha256(target).hexdigest() == meta['cpapp']['sha256_out']
    fixture = FactoryStillBatchReceive()
    writes = fixture.receive(_example_packet()).writes
    def same(lo,hi):
        assert BASE <= lo < hi <= BASE+min(len(fixture.stock),len(target))
        return target[lo-BASE:hi-BASE] == fixture.stock[lo-BASE:hi-BASE]
    rows=[]
    for spec,w in zip(COLORS,writes,strict=True):
        name,cmd,offset,entry,end,_,_ = spec
        assert (w.name,w.record.command,w.record.packet_offset,w.record.handler) == (name,cmd,offset,entry)
        rows.append(dict(command=hex(cmd), role=name, a7m4_manifest_site=owners[cmd],
                         a9m3_native_handler=hex(entry),fixture_received=w.value,
                         audited_handler_body_unchanged=same(entry,end)))
    assert [r['role'] for r in rows if not r['audited_handler_body_unchanged']] == ['style']
    controls = {'factory_selector_entry':same(0x248e94,0x248e9c),
                'capture_snapshot_copy_site':same(0xba57ac,0xba57b4),
                'factory_grid_producer':same(0x245b78,0x246c40)}
    assert all(controls.values())
    print(json.dumps(dict(component=meta['source_commit'], reference_sha256=hashlib.sha256(reference.read_bytes()).hexdigest(),
        a9m3_cp_sha256=meta['cpapp']['sha256_out'], nine_records=rows, retained_native=controls,
        scope='Matched command IDs and observed native writes; no inference that a table is consumed by a photo.'),indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('components',type=Path)
    audit(parser.parse_args().components)
