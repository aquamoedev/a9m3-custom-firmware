"""Replay real archived AP requests on a separately linked research CP, not a camera.
No fake ID on the research peer. First collect messages using a genuine matching pair;
then replay them unchanged into the research dispatcher to test the local callback.
"""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from audit_native_inline_codec import attach
from audit_slot_transport import WireRecorder
from still_send_scope import OrdinarySend,SEND
from test_still_identity import DEFAULTS,SEQ
from test_evf_selected_gamma import component_modules,Scenario,ap,cp


def run(folder,tmp):
    c,a=component_modules(folder)
    class Recorder(WireRecorder):
        def __init__(self,*args): super().__init__(*args);self.wire=[]
    scenario=Scenario(c,a,ap_type=Recorder);h=scenario.ap
    with (folder/'lib/appFw.so').open('rb') as f:
        f.seek(SEND);gate=f.read(4);f.seek(0x31c9590);entry=f.read(4)
    sender=OrdinarySend(h,gate,entry);encode=attach(h,tmp,False)
    p=cp.CpUnicornHarness(*cp.inspect_elf(cp.build_cp_elf(tmp,inline_research=True)))
    p.call(p.syms['a9clut_cp_boot_init']);d=0x4a00000;buf=d+0x3000;out=buf+0xb00
    p.mu.mem_map(d,0x4000)
    def call(name,*args):return p.call(p.syms['a9photo_dir_'+name],*args)&0xffffffff
    size=call('bytes');assert size<=2048 and not call('session',0) and call('session',43) and not call('session',43)
    def resolve(w):
        p.mu.mem_write(buf,w);p.mu.mem_write(out,b'\xfe'*72)
        rc=call('receive',buf,len(w),out)
        return rc,bytes(p.mu.mem_read(buf,len(w))),bytes(p.mu.mem_read(out,72))
    cases=[]
    for slot in (0,1,0):
        h.wire.clear();assert h.request(ap.REQ_PREVIEW,slot)==0
        records=list(h.wire)
        select=records[-1][1][1]==ap.OP_LIBRARY_SELECT
        assert records[-1][1][1] in (ap.OP_LIBRARY_COMMIT,ap.OP_LIBRARY_SELECT)
        b=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,capture_applied=True,receive=False)
        id_=sender.applied[:8]+sender.applied[16:];rc,w=encode(b,43,id_);assert rc==1
        if not select: assert resolve(w)==(0xffffffff,w,b'\xfe'*72)
        else:
            # Fresh directory before resident SELECT: a COMMIT-only observer
            # would fail here. An old-session packet must not resolve.
            assert call('session',44) and resolve(w)==(0xffffffff,w,b'\xfe'*72)
            rc,w=encode(b,44,id_);assert rc==1 and resolve(w)==(0xffffffff,w,b'\xfe'*72)
            req=bytearray(records[-1][1]);req[32]^=1
            p.receive_ipc(bytes(req));assert int.from_bytes(p.replies[0][1][12:16],'little',signed=True)<0
            assert resolve(w)==(0xffffffff,w,b'\xfe'*72)
        for route,req,ack in records:
            assert route==(0x90030001,0) and ack
            if req[1] in (ap.OP_LIBRARY_COMMIT,ap.OP_LIBRARY_SELECT):
                assert resolve(w)==(0xffffffff,w,b'\xfe'*72)
            p.reply_fault='send' if select and req[1]==ap.OP_LIBRARY_SELECT else None
            assert p.receive_ipc(req)==1
            if p.reply_fault: assert not p.replies and not p.reply_owned
            elif req[1]!=11: assert p.replies==[(0x80020002,ack)]
            else: assert int.from_bytes(p.replies[0][1][12:16],'little',signed=True)==-8  # unbranded research build
        assert resolve(w)==(1,b,id_);cases.append((w,b,id_));p.reply_fault=None
        if len(cases)==2: assert resolve(cases[0][0])==(1,cases[0][1],cases[0][2])
    h.wire.clear();assert h.request(ap.REQ_OFF)==0
    _,off,ack=h.wire[-1];assert off[1]==cp.OP_OFF and p.receive_ipc(off)==1
    assert p.replies==[(0x80020002,ack)] and not p.call(p.syms['a9clut_cp_read_selection'],out)
    w,b,id_=cases[-1];assert resolve(w)==(1,b,id_)
    print(f'PASS: automatic directory on 2 library commits and resident select before failed ACK; rejected SELECT did not register. Off kept history. CP-owned fixed storage {size} bytes. Research BUILD_ID not paired.')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('components',type=Path)
    with TemporaryDirectory() as d:run(parser.parse_args().components,Path(d))
