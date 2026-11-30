"""Compare two complete AP/CP traffic histories with opposite library slots.

Only the AP library placement differs. The pinned older archive reproduces
the missing slot; current links must expose it at the CP. No capture IDs,
task association, or extra protocol messages are supplied.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import uuid
import tempfile

from still_send_scope import OrdinarySend, SEND, X
from test_evf_selected_gamma import component_modules, scenario_modules
from test_photo_look_apply import APWithCP, ap, cp
from test_still_identity import DEFAULTS, SEQ, FILES, ROOT, IDENTITY


def private_request(raw):
    return (len(raw) >= 32 and raw[0] == 5 and
            raw[2:8] == struct.pack('<HI', cp.A9CLUT_IPC_API_ID, cp.A9CLUT_RPC_MAGIC))


class WireRecorder(APWithCP):
    def _on_code(self, mu, addr, size, data):
        name = self.stubs.get(addr)
        if name == 'clut_recv_imaging' and self.async_reply:
            # Current AP has no synchronous reply pointer. Observe the separate
            # receive boundary, including the actual build ID and selection ACKs.
            assert mu.reg_read(X[0]) == 0x80020002
            dest, = struct.unpack('<Q', mu.mem_read(mu.reg_read(X[1]), 8))
            super()._on_code(mu, addr, size, data)
            ack = bytes(mu.mem_read(dest, 32))
            route, req, previous = self.wire[-1]
            assert not previous and private_request(req) and ack[:12] == b'\x01' + req[1:12]
            self.wire[-1] = (route, req, ack)
            return
        if name != 'exec_infra_cmd':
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
    qualified = 'a9clut_cp_read_selection' in peer.syms
    def cp_selection(ready):
        dest = peer.SCRATCH + 0x7000
        guard = bytes([0x5a])*80
        peer.mu.mem_write(dest-4, guard)
        assert peer.call(peer.syms['a9clut_cp_read_selection'], dest) == ready
        buf = bytes(peer.mu.mem_read(dest-4, 80))
        assert buf[:4] == buf[-4:] == guard[:4]
        if not ready: assert buf == guard
        return buf[4:-4]
    if qualified: cp_selection(False)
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
            if qualified:
                # CP supplies its own answer. No AP fields are sent by this query.
                assert cp_selection(True) == record[:8] + record[16:]
            sources.append(record)
        packets.append(scope.run(DEFAULTS, sequence=SEQ, during=read))
    assert host.request(ap.REQ_OFF) == 0
    if qualified: cp_selection(False)
    # Check that the recorder actually saw the native packet and both kinds
    # of activation, including deduplicated re-selection on the third send.
    private = [raw[1] for _, raw, _ in host.wire if private_request(raw)]
    assert private.count(ap.OP_LIBRARY_COMMIT if qualified else cp.OP_COMMIT) == 2
    assert private.count(ap.OP_LIBRARY_SELECT if qualified else cp.OP_SELECT) == 1
    assert private[-1] == cp.OP_OFF
    assert [raw for _, raw, _ in host.wire if not private_request(raw)] == packets
    assert len(set(packets)) == 1
    return host.wire, sources


def mixed_peers(new, old, files):
    for ap_modules, cp_modules, current_ap in ((new[1],old[0],True),(old[1],new[0],False)):
        h = WireRecorder(*ap_modules, 0x10000000, files)
        h.wire = []
        p = h.peer = cp.CpUnicornHarness(*cp_modules)
        p.call(p.syms['a9clut_cp_boot_init'])
        assert h.request(ap.REQ_SCAN) == 0 and h.request(ap.REQ_IMPORT,3,0) == 0
        result = h.request(ap.REQ_COMMIT,3)
        (_, api), req, reply = h.wire[-1]
        assert api == cp.A9CLUT_IPC_API_ID
        if current_ap:
            assert result != 0 and req[1] == ap.OP_LIBRARY_COMMIT
            assert struct.unpack_from('<i',reply,12)[0] == -1
            assert p.send_rpc(cp.OP_STATUS,94)[2] == 0
        else:
            assert result == 0 and req[1] == cp.OP_COMMIT
            assert p.send_rpc(cp.OP_STATUS,94)[2] == 0xc0
            dest = p.SCRATCH + 0x7000
            before = bytes([0xaa])*72
            p.mu.mem_write(dest,before)
            assert not p.call(p.syms['a9clut_cp_read_selection'],dest)
            assert bytes(p.mu.mem_read(dest,72)) == before
    print('Mixed peers: old CP rejects qualified activation; legacy AP selects no library identity.')


def audit(tmp, directory, old):
    modules = scenario_modules(tmp, directory)
    words = None, None
    if directory:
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
    new = 'a9clut_cp_read_selection' in modules[0][1]
    legacy = bool(directory and json.loads((directory/'build-manifest.json').read_text(
        encoding='utf8'))['source_commit'] == 'c4799c2a98052005b1e3d8f573556dd5a12253fa')
    assert new != legacy, 'current CP must implement the library selection reader'
    if new:
        changed = []
        for (route, raw, ack), (r2, raw2, ack2) in zip(left,right,strict=True):
            assert route == r2 and ack == ack2
            if raw == raw2: continue
            op = raw[1]
            offset = {ap.OP_LIBRARY_COMMIT:56, ap.OP_LIBRARY_SELECT:64}[op]
            assert raw[:offset] == raw2[:offset] and raw[offset+4:] == raw2[offset+4:]
            changed.append(struct.unpack_from('<I',raw,offset)[0])
        assert changed == [3, 15, 3]
    else:
        assert left == right
    assert len(a) == len(b) == 3
    for x, y in zip(a, b, strict=True):
        assert x[:56] == y[:56] and x[56:60] != y[56:60] and x[60:] == y[60:]
    if old:
        assert new
        mixed_peers(modules,component_modules(old),files)
    print(f'{len(left)} transactions; ' + ('only three activation slot fields differ; ' if new else 'identical; ') +
          f'{sum(len(raw) for _, raw, _ in left)} request bytes, '
          f'{sum(len(rep) for _, _, rep in left)} reply bytes; '
          'AP recorded slots 3/15/3 vs 15/3/15.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('components', type=Path, nargs='?')
    parser.add_argument('--old',type=Path,help='exercise a real previous archive on each side')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        audit(Path(tmp), args.components, args.old)
