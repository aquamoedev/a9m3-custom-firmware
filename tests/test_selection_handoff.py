"""Read the AP frame source while its worker is stopped after native CP dispatch."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import uuid

from test_evf_selected_gamma import scenario_modules
from test_photo_look_apply import APWithCP, ap, cp
from test_photo_task_binding import ROOT, FILES
from still_send_scope import OrdinarySend, SEND
from test_still_identity import IDENTITY, DEFAULTS, SEQ


def run(tmp, components):
    c, a = scenario_modules(tmp, components)
    raws = [(ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes()
            for name in FILES]
    assert [hashlib.sha256(raw).hexdigest() for raw in raws] == list(FILES.values())
    docs = [json.loads(raw) for raw in raws]
    digests = [bytes.fromhex(doc['payload_sha256']) for doc in docs]
    host = APWithCP(*a, 0x10000000, dict(zip(('a.json', 'b.json'), raws, strict=True)))
    peer = host.peer = cp.CpUnicornHarness(*c)
    peer.call(peer.syms['a9clut_cp_boot_init'])
    assert host.request(ap.REQ_SCAN) == 0
    for i in range(2):
        assert host.request(ap.REQ_IMPORT, i, i) == 0
    assert host.request(ap.REQ_COMMIT, 0) == 0

    gate = entry = None
    if components:
        with (components/'lib/appFw.so').open('rb') as f:
            f.seek(SEND); gate = f.read(4)
            f.seek(0x31c9590); entry = f.read(4)
    scope = OrdinarySend(host, gate, entry)
    def frame(expected):
        def read():
            out = host.scratch + 0x6000
            sentinel = b'\xa5'*IDENTITY.size
            host.mu.mem_write(out, sentinel)
            ok = host.call('a9clut_ap_still_identity', host.scratch+0x18000, SEQ, out)
            result = bytes(host.mu.mem_read(out, len(sentinel)))
            actual = IDENTITY.unpack(result)[-1] if ok else None
            assert actual == expected, ('AP source', actual and actual.hex(), expected and expected.hex())
            if not ok: assert result == sentinel
        scope.run(DEFAULTS, sequence=SEQ, during=read, apply=expected is not None, receive=False)

    def change(kind, slot, pauses):
        ticket = host.call('a9clut_worker_submit', kind, slot, 0, 0, 0)
        assert ticket
        obj = host.registered_jobs[-1][1]
        mu, regs = host.mu, ap.A64
        vt, = struct.unpack('<Q', mu.mem_read(obj, 8))
        execute, = struct.unpack('<Q', mu.mem_read(vt+16, 8))
        mu.reg_write(regs.UC_ARM64_REG_SP, host.stack_top-0x400)
        mu.reg_write(regs.UC_ARM64_REG_X0, obj)
        mu.reg_write(regs.UC_ARM64_REG_X30, host.ret_sentinel)
        for op, marker, expected in pauses:
            host.pause_after_op = op
            mu.emu_start(execute, host.ret_sentinel, timeout=60_000_000)
            assert host.pause_after_op is None and host.rpc_log[-1] == op
            status, bank, active, gen = peer.send_rpc(cp.OP_STATUS, 0x8710)
            assert status == 0 and active == marker
            if 'a9clut_cp_read_selection' in peer.syms:
                dest = peer.SCRATCH + 0x7000
                empty = b'\xa5'*72
                peer.mu.mem_write(dest,empty)
                assert peer.call(peer.syms['a9clut_cp_read_selection'],dest) == bool(marker)
                want = empty
                if marker:
                    # The fixture activated slot 0 first, then 1, with no reuse.
                    i = marker-0xc0
                    want = struct.pack('<QII32sII16s',gen,bank,100,digests[i],i,
                                       docs[i]['revision'],uuid.UUID(docs[i]['id']).bytes)
                assert bytes(peer.mu.mem_read(dest,72)) == want
            ctx = mu.context_save()
            host.stack_top -= 0x20000
            frame(expected)
            host.stack_top += 0x20000
            mu.context_restore(ctx)
            execute = mu.reg_read(regs.UC_ARM64_REG_X30)
        mu.emu_start(execute, host.ret_sentinel, timeout=60_000_000)
        assert mu.reg_read(regs.UC_ARM64_REG_PC) == host.ret_sentinel and host.poll(ticket) == 0

    frame(digests[0])
    change(ap.REQ_COMMIT, 1, [(cp.OP_BEGIN, 0xc0, digests[0]),
                              (cp.OP_COMMIT, 0xc1, None)])
    frame(digests[1])
    change(ap.REQ_COMMIT, 0, [(cp.OP_SELECT, 0xc0, None)])
    frame(digests[0])
    change(ap.REQ_OFF, 0, [(cp.OP_OFF, 0, None)])
    frame(None)
    print('[PASS] AP frame reads span BEGIN, activating COMMIT, resident SELECT and OFF; '
          'after CP changes, no obsolete source is issued before local publication')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--components', type=Path)
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as d:
        run(Path(d), args.components)
