"""Source-linked AP owns the workspace. Native sender bytes come from a release.
No patched call-site or device image; exact CP ID is paired in this temporary ELF.
"""
import argparse
from pathlib import Path
import struct
import tempfile
from elftools.elf.elffile import ELFFile
from audit_inline_send_owner import Host
from audit_id_factory_sender import install_sender,ENTRY
from test_evf_selected_gamma import Scenario,component_modules,ap
from still_send_scope import OrdinarySend,X,SP
from factory_still_color_space import encode_record,RECORD_OFFSET
from test_still_identity import DEFAULTS,SEQ
from audit_native_inline_codec import attach


def run(folder,tmp):
    c,_=component_modules(folder);path=ap.build_ap_m3_elf(tmp,inline_research=True)
    compiled=ap.parse_ap_elf(path);syms=compiled[1]
    peer_id=c[1]['a9clut_cp_build_id'];sec=c[0]['.text'];ident=sec[2][peer_id-sec[0]:peer_id-sec[0]+16]
    with path.open('r+b') as f:
        off,=ELFFile(f).address_offsets(syms['a9clut_expected_cp_id'],16)
        f.seek(off);assert f.read(16)==bytes(16);f.seek(off);f.write(ident)
    a=ap.parse_ap_elf(path);s=Scenario(c,a,ap_type=Host);h=s.ap
    sender=OrdinarySend(h);restore=attach(s.cp,tmp,True)
    assert h.request(ap.REQ_PREVIEW,0)==0
    out=s.cp.SCRATCH+0x4100;assert s.cp.call(s.cp.syms['a9clut_cp_read_selection'],out)
    identity=bytes(s.cp.mu.mem_read(out,72))
    work=h.bias+syms['owned_send'];assert 0x095e0000<=syms['owned_send']<=0x095f0000-2648
    assert bytes(h.mu.mem_read(work,2648))==bytes(2648)
    packets=[];events=install_sender(folder,h,2640,lambda b,src:packets.append(b),received_headers=False)
    for epoch,want in ((0,False),(43,True),(43,False),(44,True)):
        if epoch==43 and not want:h.call('a9photo_send_owned_retire')
        else:assert h.call('a9photo_send_owned_open',epoch)==int(want)
        h.native_entries=[];packets.clear();events.clear()
        original=h.scratch+0x23000
        def send():
            settings=h.scratch+0x18000;raw=bytes(h.mu.mem_read(settings,0xd88))
            b=bytearray(sender.encode(raw));b[RECORD_OFFSET:RECORD_OFFSET+12]=encode_record(raw)
            h.mu.mem_write(original,bytes(b));h.mu.reg_write(X[5],0);h.mu.reg_write(X[6],settings)
            h.mu.reg_write(X[7],0xdeadbeef) # ignored; no workspace pointer argument
            h.inline_running=True
            try:h.call('a9photo_send_owned',0x90030001,original,2640,0,0)
            finally:h.inline_running=False
            assert bytes(h.mu.mem_read(original,len(b)))==b and len(packets)==1
            assert h.native_entries==[work+8 if want else original]
            assert events==['alloc','source','copy','lock','send','unlock']
            if want:assert restore(packets[0],epoch,identity)==(1,bytes(b))
            else:assert packets[0]==b
        sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,during=send,receive=False)
    assert not h.call('a9photo_send_owned_open',45)
    h.call('a9photo_send_owned_retire');assert not h.call('a9photo_send_owned_open',43)
    assert not any(lo<=0x37000000<=hi for lo,hi,_ in h.mu.mem_regions())
    print('PASS AP static workspace: zero-init, no external pointer, closed/open/retired/new-epoch sends; no detached AP encoder module.')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('components',type=Path)
    with tempfile.TemporaryDirectory() as d:run(p.parse_args().components,Path(d))
