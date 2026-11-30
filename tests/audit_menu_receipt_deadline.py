"""Test the effect of AP receipt timing on actual menu and activation decisions.

Separate processor VMs; simulated file I/O, scheduling, queue and shutter callee.
The sender returns normally. No camera, gallery or JPEG data is observed.
"""
import argparse
import struct
from pathlib import Path
from audit_id_receipt_deadline import Timed, install_readers, BIAS, SRC
from test_evf_selected_gamma import component_modules, ap, cp


class Menu(Timed, ap.SelectorHarness):
    def __init__(self,*args):
        self.in_receiver=False
        self.at_poll=1250
        self.deliveries=0
        self.source,self.length=SRC,32
        super().__init__(*args)

    def _on_code(self,mu,addr,n,data):
        if addr not in self.stubs: return  # real OSAL reader replaced this stub
        if self.stubs[addr]=='usleep' and self.have_ack and self.rpc_log[-1]!=11:
            self.at_receipt=self.at_poll  # only the ID request has a scheduled delay
        super()._on_code(mu,addr,n,data)


def run(folder, at, expected):
    c,a=component_modules(folder)
    look=(ap.ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes()
    h=Menu(*a,BIAS,{'acros.json':look})
    h.at_receipt=at
    h.peer=cp.CpUnicornHarness(*c,synthetic_gamma=True)
    h.peer.call(h.peer.syms['a9clut_cp_boot_init'])
    install_readers(h,folder/'lib/appFw.so')
    seen=set()
    def leave(*_): h.in_receiver=False
    def enter(mu,*_):
        ret=mu.reg_read(ap.A64.UC_ARM64_REG_X30)
        if ret not in seen:
            mu.hook_add(ap.uc.UC_HOOK_CODE,leave,begin=ret,end=ret)
            seen.add(ret)
    addr=BIAS+h.syms['a9clut_recv_imaging']
    h.mu.hook_add(ap.uc.UC_HOOK_CODE,enter,begin=addr,end=addr)
    assert h.request(ap.REQ_SCAN)==h.request(ap.REQ_IMPORT,0)==0
    assert h.call('a9clut_ui_open_selector')==0
    h.paint(); before=dict(h.internal_fs)
    def press_and_finish(key):
        h.key(key); h.callback(h.registered_jobs[-1][1],2); h.paint()
        return h.labels[-1]
    preview=press_and_finish(0x02010003)
    assert before==h.internal_fs
    saved=press_and_finish(0x0201000c)
    assert before!=h.internal_fs
    dest=h.scratch+0x4800
    frame=h.call('a9clut_ap_frame_selection',dest,dest+0x100)
    peer_dest=h.peer.SCRATCH+0x4000
    selected=h.peer.call(h.peer.syms['a9clut_cp_read_selection'],peer_dest)
    assert bool(frame)==bool(selected)==expected
    assert saved==('Saved. CP OK: 30710551' if expected else 'Saved. No ID reply')
    assert preview==('LUT 01: ACROS' if expected else 'Native only. No ID reply')
    assert h.rpc_log.count(11)==1
    if expected:
        assert bytes(h.mu.mem_read(dest+0x100,24))==bytes(h.peer.mu.mem_read(peer_dest+48,24))
        assert int.from_bytes(h.mu.mem_read(dest+0x100,4),'little')==0 and cp.OP_COMMIT in h.rpc_log
    else: assert h.rpc_log==[11]
    ops=list(h.rpc_log)
    h.key(0x0201000f); assert h.word(0)==0
    req=h.scratch+0x2800
    h.mu.mem_write(req+0xf0,struct.pack('<II',0,0))
    h.call('a9clut_tramp_capture_cmd',req,0)
    assert h.capture_seen==1 and h.rpc_log==ops
    print(folder.name,at,'ms receipt; 1250 ms poll:',preview,'|',saved,'AP/CP selected',frame,selected,'capture forwarded once')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('folder',type=Path); p.add_argument('--legacy',action='store_true')
    args=p.parse_args(); run(args.folder,10,not args.legacy); run(args.folder,1100,False)
