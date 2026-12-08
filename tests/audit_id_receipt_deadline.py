"""Deliver a real paired BUILD_ID frame at an independently scheduled receive time.
The host controls CLOCK_MONOTONIC and scheduling, not the ID or the mailbox.
No hardware timing, device I/O, or rendered frame is observed.
"""
import argparse
import json
import struct
from ctypes import c_int32
from pathlib import Path
from audit_build_id_osal_headers import HeaderLink, install_readers, BIAS, SRC
from test_evf_selected_gamma import component_modules, ap, cp


class Timed(HeaderLink):
    def _on_code(self, mu, address, n, user):
        name = self.stubs.get(address)
        if name == 'usleep' and self.have_ack:
            self.in_receiver = True
            self.deliveries += 1
        super()._on_code(mu,address,n,user)

    def _on_svc(self, mu, nr, data):
        if mu.reg_read(ap.A64.UC_ARM64_REG_X8) == 113:
            dest = mu.reg_read(ap.A64.UC_ARM64_REG_X1)
            assert mu.reg_read(ap.A64.UC_ARM64_REG_X0) == 1
            t = self.at_receipt if self.in_receiver else self.at_poll if self.deliveries else 0
            sec, ms = divmod(t, 1000)
            mu.mem_write(dest, struct.pack('<qq', self.seconds + sec, ms*1000000))
            mu.reg_write(ap.A64.UC_ARM64_REG_X0, 0)
            return
        super()._on_svc(mu,nr,data)


def run(folder,legacy):
    c,a = component_modules(folder)
    target = bytes.fromhex(json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))['cpapp']['build_id'])
    h = Timed(*a,BIAS,{})
    h.source,h.length = SRC,32
    h.peer = cp.CpUnicornHarness(*c,synthetic_gamma=True)
    h.peer.call(h.peer.syms['a9clut_cp_boot_init'])
    install_readers(h,folder/'lib/appFw.so')
    # usleep's return address is exactly the worker continuation after our receive
    # callback. Mark that instruction, not a guessed count of clock syscalls.
    hooks=[]
    def leave_receiver(mu,*_): h.in_receiver=False
    def arm(mu,*_):
        if h.in_receiver:
            ret=mu.reg_read(ap.A64.UC_ARM64_REG_X30)
            hooks.append(mu.hook_add(ap.uc.UC_HOOK_CODE,leave_receiver,begin=ret,end=ret))
    addr=BIAS+h.syms['a9clut_recv_imaging']; h.mu.hook_add(ap.uc.UC_HOOK_CODE,arm,begin=addr,end=addr)
    out=h.scratch+0x6100
    for at,read in ((10,20),(10,1250),(999,1250),(1000,1250),(1100,1250),(20,30)):
        h.at_receipt,h.at_poll,h.deliveries,h.in_receiver = at,read,0,False
        h.mu.mem_write(out,b'\xa5'*16)
        status=c_int32(h.call('a9clut_ap_read_cp_build_id',out)).value
        assert h.deliveries==1 and not h.in_receiver
        ok=(read if legacy else at)<1000
        assert status==(0 if ok else -900),(at,read,status)
        assert bytes(h.mu.mem_read(out,16))==(target if ok else b'\xa5'*16)
        print(folder.name, 'received_ms',at,'polled_ms',read,'status',status)
        for hook in hooks: h.mu.hook_del(hook)
        hooks.clear()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path);parser.add_argument('--legacy',action='store_true')
    args=parser.parse_args();run(args.folder,args.legacy)
