"""Verify the research CP's optional build-ID reply against archived component bytes.

The two processor programs run in separate VMs; delivery and reply copying
are provided by the fixture. No hardware, installation or boot is observed.
"""
import argparse
from ctypes import c_int32
import hashlib
import json
from pathlib import Path

from test_evf_selected_gamma import APWithCP, ap, cp, component_modules


def verify(folder, previous):
    c, a = component_modules(folder)
    meta = json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))['cpapp']
    raw = bytearray((folder/'cp/cpapp-b.bin').read_bytes())
    assert hashlib.sha256(raw).hexdigest() == meta['sha256_out']
    at = meta['build_id_file_offset']
    assert 0 <= at <= len(raw)-16
    expected = bytes.fromhex(meta['build_id'])
    assert len(expected) == 16 and expected != bytes(16) and raw[at:at+16] == expected
    raw[at:at+16] = bytes(16)
    digest = hashlib.sha256(raw)
    assert digest.digest()[:16] == expected and digest.hexdigest() == meta['normalized_sha256']

    def machine(obj):
        return cp.CpUnicornHarness(*obj,synthetic_gamma=True)

    class Link(APWithCP):
        reply_fault = ''
        def _on_code(self,mu,addr,size,data):
            rpc = self.stubs.get(addr) == 'exec_infra_cmd'
            if rpc:
                buf = self.reply_buf if self.async_reply else mu.reg_read(ap.A64.UC_ARM64_REG_X4)
                req = mu.reg_read(ap.A64.UC_ARM64_REG_X1)
                op = mu.mem_read(req+1,1)[0]
            super()._on_code(mu,addr,size,data)
            if rpc and op == 11:
                if self.reply_fault == 'sequence':
                    mu.mem_write(buf+8,bytes(4))
                elif self.reply_fault == 'unmarked':
                    mu.mem_write(buf+16,bytes(16))

    look = (ap.ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes()
    h = Link(*a,0x10000000,{'a.json':look})
    h.peer = peer = machine(c)
    out = h.scratch+0x6500
    guard = bytes([0xa5])*24
    def query(status):
        h.mu.mem_write(out-4,guard)
        before = (len(h.rpc_log),len(h.registered_jobs),dict(h.internal_fs))
        got = c_int32(h.call('a9clut_ap_read_cp_build_id',out)).value
        assert got == status,(got,status)
        want = guard[:4]+expected+guard[-4:] if status == 0 else guard
        assert bytes(h.mu.mem_read(out-4,24)) == want
        assert h.rpc_log[before[0]:] == [11] and (len(h.registered_jobs),h.internal_fs)==before[1:]
    query(-8)  # new CP has not initialized
    peer.call(peer.syms['a9clut_cp_boot_init'])
    assert h.request(ap.REQ_SCAN) == h.request(ap.REQ_IMPORT,0) == h.request(ap.REQ_PREVIEW,0) == 0
    active = peer.send_rpc(cp.OP_STATUS,910)
    assert active[0]==0 and active[2]==0xc0+active[1]
    query(0)
    for fault in ('sequence','unmarked'):
        h.reply_fault = fault
        query(-900)
    h.reply_fault = ''
    query(0)
    assert peer.send_rpc(cp.OP_STATUS,911)==active
    if previous:
        old, _ = component_modules(previous)
        h.peer = machine(old)
        h.peer.call(h.peer.syms['a9clut_cp_boot_init'])
        query(-1)  # previous archived CP understands RPC but not the build-ID operation
    print(f'[PASS] archived CP self-reports {expected.hex()}; normalized whole component matches. '
          'Look, queued jobs and stored files unchanged; failures leave the output untouched.')


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('folder',type=Path)
    p.add_argument('--previous',type=Path,help='archived component without BUILD_ID support')
    args=p.parse_args()
    verify(args.folder,args.previous)
