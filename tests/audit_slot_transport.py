"""Compare two complete AP/CP traffic histories of the c4799c2 research pair.

Only the AP library placement differs. No capture IDs, task association, or
extra protocol messages are supplied. This is a counterexample for that
archive, not a requirement that future protocols omit slot identity.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import uuid

from still_send_scope import OrdinarySend, SEND, X
from test_evf_selected_gamma import component_modules
from test_photo_look_apply import APWithCP, ap, cp
from test_still_identity import DEFAULTS, SEQ, FILES, ROOT, IDENTITY


class WireRecorder(APWithCP):
    def _on_code(self, mu, addr, size, data):
        if self.stubs.get(addr) != 'exec_infra_cmd':
            return super()._on_code(mu, addr, size, data)
        rd = mu.reg_read
        raw = bytes(mu.mem_read(rd(X[1]), rd(X[2])))
        reply_ptr, reply_len = rd(X[4]), rd(X[5])
        route = (rd(X[0]), rd(X[3]))
        super()._on_code(mu, addr, size, data)
        self.wire.append((route, raw, bytes(mu.mem_read(reply_ptr, reply_len)) if reply_len else b''))


def observe(modules, words, slots, files, docs):
    c, a = modules
    host = WireRecorder(*a, 0x10000000, files)
    host.wire = []
    peer = host.peer = cp.CpUnicornHarness(*c)
    peer.call(peer.syms['a9clut_cp_boot_init'])
    assert host.request(ap.REQ_SCAN) == 0
    for i, slot in enumerate(slots):
        assert host.request(ap.REQ_IMPORT, slot, i) == 0
    scope = OrdinarySend(host, *words)
    packets, sources = [], []
    for i in (0, 1, 0):
        assert host.request(ap.REQ_COMMIT, slots[i]) == 0
        def read():
            out = host.scratch + 0x6200
            assert host.call('a9clut_ap_still_selection', host.scratch+0x18000, SEQ, out)
            record = bytes(host.mu.mem_read(out, 80))
            assert IDENTITY.unpack(record[:56])[-1] == bytes.fromhex(docs[i]['payload_sha256'])
            assert struct.unpack_from('<II16s', record, 56) == (
                slots[i], docs[i]['revision'], uuid.UUID(docs[i]['id']).bytes)
            sources.append(record)
        packets.append(scope.run(DEFAULTS, sequence=SEQ, during=read))
    assert host.request(ap.REQ_OFF) == 0
    # Check that the recorder actually saw the native packet and both kinds
    # of activation, including deduplicated re-selection on the third send.
    private = [raw[1] for (_, api), raw, _ in host.wire if api == cp.A9CLUT_IPC_API_ID]
    assert private.count(cp.OP_COMMIT) == 2 and private.count(cp.OP_SELECT) == 1
    assert private[-1] == cp.OP_OFF
    assert [raw for (_, api), raw, _ in host.wire if api == 0] == packets
    assert len(set(packets)) == 1
    return host.wire, sources


def audit(directory):
    modules = component_modules(directory)
    with (directory/'lib/appFw.so').open('rb') as f:
        f.seek(SEND)
        gate = f.read(4)
        f.seek(0x31c9590)
        words = gate, f.read(4)
    files, docs = {}, []
    for i, (name, digest) in enumerate(FILES.items()):
        raw = (ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest
        files[f'{i}.json'] = raw
        docs.append(json.loads(raw))
    left, a = observe(modules, words, (3, 15), files, docs)
    right, b = observe(modules, words, (15, 3), files, docs)
    assert left == right
    assert len(a) == len(b) == 3
    for x, y in zip(a, b, strict=True):
        assert x[:56] == y[:56] and x[56:60] != y[56:60] and x[60:] == y[60:]
    print(f'{len(left)} identical transactions in order; '
          f'{sum(len(raw) for _, raw, _ in left)} request bytes, '
          f'{sum(len(rep) for _, _, rep in left)} reply bytes; '
          'AP recorded slots 3/15/3 vs 15/3/15.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('components', type=Path)
    audit(parser.parse_args().components)
