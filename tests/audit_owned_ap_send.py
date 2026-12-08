"""Source-linked AP owns the workspace. Native sender bytes come from a release.
One BL is temporarily replaced in VM memory only; no device image is emitted.
Exact CP ID is paired in this temporary ELF; original six sender args and X19
settings provenance are tested with poisoned X6/X7.
"""
import argparse
from pathlib import Path
import struct
import tempfile
from elftools.elf.elffile import ELFFile
from audit_inline_send_owner import Host
from audit_id_factory_sender import install_sender,ENTRY
from test_evf_selected_gamma import Scenario,component_modules,ap
from still_send_scope import OrdinarySend,X,SP,SEND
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
        if epoch==43 and not want:
            before=(len(h.rpc_log),len(h.registered_jobs),dict(h.internal_fs))
            h.call('a9clut_hook_power_quiesce');h.call('a9clut_hook_power_resume')
            assert (len(h.rpc_log),len(h.registered_jobs),h.internal_fs)==before
            assert bytes(h.mu.mem_read(work,8))==struct.pack('<II',3,43),'standby did not retire workspace'
            assert not h.call('a9photo_send_owned_open',43)
        else:
            assert h.call('a9photo_send_owned_open',epoch)==int(want)
            if epoch==44:
                # RPC uses the established APWithCP transport; the native
                # sender installed below is scoped to 2640-byte batch probes.
                entry_bytes=bytes(h.mu.mem_read(h.bias+ENTRY,4))
                h.mu.mem_write(h.bias+ENTRY,bytes.fromhex('c0035fd6'));h.mu.ctl_remove_cache(h.bias+ENTRY,h.bias+ENTRY+4)
                try:assert h.request(ap.REQ_PREVIEW,0)==0
                finally:
                    h.mu.mem_write(h.bias+ENTRY,entry_bytes);h.mu.ctl_remove_cache(h.bias+ENTRY,h.bias+ENTRY+4)
        h.native_entries=[];packets.clear();events.clear()
        original=h.scratch+0x23000
        def send():
            settings=h.scratch+0x18000;raw=bytes(h.mu.mem_read(settings,0xd88))
            b=bytearray(sender.encode(raw));b[RECORD_OFFSET:RECORD_OFFSET+12]=encode_record(raw)
            h.mu.mem_write(original,bytes(b));h.mu.reg_write(X[5],0);h.mu.reg_write(X[6],0xdead0006)
            h.mu.reg_write(X[7],0xdead0007) # poisoned unused arguments
            h.mu.reg_write(X[19],settings);h.mu.reg_write(X[20],original)
            for i in range(21,30):h.mu.reg_write(X[i],0xabc00000+i)
            expected_saved=[h.mu.reg_read(X[i]) for i in range(19,30)]
            before_sp=h.stack_top-0x400
            h.inline_running=True
            # Patch only this VM's single BL for the duration of the probe.
            # Execute the caller branch, not a direct test call to the gate.
            callsite=h.bias+SEND;saved_branch=bytes(h.mu.mem_read(callsite,4))
            target=h.bias+h.syms['a9photo_still_send_gate']
            h.mu.mem_write(callsite,struct.pack('<I',0x94000000|(((target-callsite)//4)&0x3ffffff)))
            h.mu.ctl_remove_cache(callsite,callsite+4)
            for r,v in zip(X[:5],(0x90030001,original,2640,0,0)):h.mu.reg_write(r,v)
            h.mu.reg_write(SP,before_sp)
            try:
                if epoch!=44:h.mu.emu_start(callsite,callsite+4,count=200000)
                else:
                    hook=h.mu.hook_add(ap.uc.UC_HOOK_CODE,lambda m,*_:m.emu_stop(),begin=h.bias+ENTRY,end=h.bias+ENTRY)
                    for r,v in zip(X[:5],(0x90030001,original,2640,0,0)):h.mu.reg_write(r,v)
                    h.mu.reg_write(SP,before_sp)
                    try:h.mu.emu_start(callsite,callsite+4,count=200000)
                    finally:h.mu.hook_del(hook)
                    assert h.mu.reg_read(ap.A64.UC_ARM64_REG_PC)==h.bias+ENTRY
                    saved=h.mu.context_save();buf=bytes(h.mu.mem_read(work+4,2644))
                    before=(len(h.rpc_log),len(h.registered_jobs),dict(h.internal_fs))
                    h.stack_top-=0x10000
                    try:
                        h.call('a9clut_hook_power_quiesce');h.call('a9clut_hook_power_resume')
                        assert bytes(h.mu.mem_read(work,4))==struct.pack('<I',4)
                        assert not h.call('a9photo_send_owned_open',45)
                    finally:h.stack_top+=0x10000;h.mu.context_restore(saved)
                    assert bytes(h.mu.mem_read(work+4,2644))==buf
                    assert (len(h.rpc_log),len(h.registered_jobs),h.internal_fs)==before
                    h.native_entries.clear() # resume re-observes entry; no instruction was executed there
                    h.mu.emu_start(h.bias+ENTRY,callsite+4,count=200000)
                    assert h.mu.reg_read(ap.A64.UC_ARM64_REG_PC)==callsite+4
                    assert bytes(h.mu.mem_read(work,8))==struct.pack('<II',3,44)
            finally:
                h.inline_running=False;h.mu.mem_write(callsite,saved_branch);h.mu.ctl_remove_cache(callsite,callsite+4)
            assert h.mu.reg_read(ap.A64.UC_ARM64_REG_PC)==callsite+4
            assert h.mu.reg_read(SP)==before_sp and [h.mu.reg_read(X[i]) for i in range(19,30)]==expected_saved
            assert bytes(h.mu.mem_read(original,len(b)))==b and len(packets)==1,(epoch,want,h.native_entries,len(packets),events)
            assert h.native_entries==[work+8 if want else original]
            assert events==['alloc','source','copy','lock','send','unlock']
            if want:assert restore(packets[0],epoch,identity)==(1,bytes(b))
            else:assert packets[0]==b
        sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,during=send,receive=False)
    assert not h.call('a9photo_send_owned_open',44)
    assert h.call('a9photo_send_owned_open',45)==1
    assert not h.call('a9photo_send_owned_open',46)
    h.call('a9photo_send_owned_retire');assert not h.call('a9photo_send_owned_open',43)
    assert not any(lo<=0x37000000<=hi for lo,hi,_ in h.mu.mem_regions())
    print('PASS VM-only BL -> X19 bridge -> owned workspace -> one factory send: X19-X29/SP and caller return preserved; poisoned X6/X7 ignored. Quiesce retires idle/busy work, late send drains. No detached AP encoder module.')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('components',type=Path)
    with tempfile.TemporaryDirectory() as d:run(p.parse_args().components,Path(d))
