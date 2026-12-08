"""Which look produced an ordinary settings send? Two counterexamples for 59ca3ca.

Repeated sightings of one batch never stand in for a shutter or a JPEG.
Both virtual machines run the archived components. The scheduler chooses a
legal interleaving in the harness; there is no buffering/reordering of RPC.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import uuid

from audit_slot_transport import WireRecorder, private_request
from still_send_scope import OrdinarySend, SEND
import tempfile
from test_evf_selected_gamma import scenario_modules
from test_photo_look_apply import ap, cp
from test_still_identity import FILES, ROOT, DEFAULTS, SEQ


def run(tmp,directory,capture):
    c, a = scenario_modules(tmp,directory)
    gate = entry = None
    if directory:
        with (directory/'lib/appFw.so').open('rb') as f:
            f.seek(SEND)
            gate = f.read(4)
            f.seek(0x31c9590)
            entry = f.read(4)
    files, tags = {}, []
    for i, (name, sha) in enumerate(FILES.items()):
        raw = (ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes()
        assert hashlib.sha256(raw).hexdigest() == sha
        files[f'{i}.json'] = raw
        doc = json.loads(raw)
        tags.append(bytes.fromhex(doc['payload_sha256']) +
                    struct.pack('<II16s', i, doc['revision'], uuid.UUID(doc['id']).bytes))

    def history(*, change_in_formatter=False, veto=False, damage=False):
        h = WireRecorder(*a, 0x10000000, files)
        h.wire = []
        p = h.peer = cp.CpUnicornHarness(*c)
        p.call(p.syms['a9clut_cp_boot_init'])
        assert h.request(ap.REQ_SCAN) == 0
        for i in range(2):
            assert h.request(ap.REQ_IMPORT, i, i) == 0
        assert h.request(ap.REQ_COMMIT, 0) == 0
        if not change_in_formatter:
            assert h.request(ap.REQ_COMMIT, 1) == 0
        scope = OrdinarySend(h, gate, entry)
        sampled = []
        def read_ap():
            addr = h.scratch+0x6200
            guard = bytes([0x55])*80
            h.mu.mem_write(addr, guard)
            ok = h.call('a9clut_ap_still_selection',h.scratch+0x18000,SEQ,addr)
            raw = bytes(h.mu.mem_read(addr,80))
            if not ok:
                assert raw == guard
                return None
            assert struct.unpack_from('<II',raw,8) == (SEQ,1)
            return raw[:8]+raw[16:]  # same 72 data bytes as CP, excluding AP scope fields
        def payload():
            before = read_ap()
            if change_in_formatter:
                # Park the real formatter; the independent worker performs its
                # entire B activation before this invocation transmits anything.
                assert h.request(ap.REQ_COMMIT,1) == 0
            assert read_ap() == before
            sampled.append(before)
        def damage_record(packet):
            packet[0x6de] ^= 1  # command ID, not the user's native adjustment
        packet = scope.run(DEFAULTS,sequence=SEQ,source_gate=int(veto),
                           native_values=DEFAULTS,apply=not (veto or damage),during=payload,
                           receive=False,capture_applied=capture,damage=damage_record if damage else None)
        assert len(sampled) == 1
        route, raw, ack = h.wire[-1]
        assert route == (0x90030001,0) and raw == packet and ack == b''
        assert all(len(reply) == 32 for _, req, reply in h.wire if private_request(req))
        # This query is CP-local: no send, device clock, or ID mapping is added.
        dest = p.SCRATCH+0x7000
        assert p.call(p.syms['a9clut_cp_read_selection'],dest)
        cp_current = bytes(p.mu.mem_read(dest,72))
        assert cp_current[16:] == tags[1]
        if capture:
            applied=scope.applied
            if veto or damage:
                assert applied is None
            else:
                assert struct.unpack_from('<II',applied,8)==(SEQ,1)
                assert applied[:8]+applied[16:] == sampled[0]
        received = None if damage else scope.native.receive(packet).settings_payload
        return h.wire, cp_current, received, sampled[0]

    late, normal, excluded = (history(change_in_formatter=True), history(), history(veto=True))
    assert late[:3] == normal[:3] == excluded[:3]
    assert late[3][16:] == tags[0] and normal[3] == normal[1] and excluded[3] is None
    if capture:
        broken = history(damage=True)
        assert broken[3] == normal[3]  # registered AP scope was valid, actual batch was rejected
        print('Per-send result: ACROS / Velvia / untouched. Damaged encoded record vetoed '
              'even with a valid AP source; no source result was issued.')
    ack_bytes = sum(len(reply) for _, _, reply in normal[0])
    print(f'{len(normal[0])} identical transactions, {ack_bytes} reply bytes; final 0x4063, native settings and CP '
          'selection identical. AP source: ACROS / Velvia / no eligible source.')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('components',type=Path,nargs='?')
    parser.add_argument('--capture-applied',action='store_true',help='supply AP-local output to the new projector')
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        run(Path(d),args.components,args.capture_applied or not args.components)
