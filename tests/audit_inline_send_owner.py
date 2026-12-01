"""Exercise the uninstalled AP adapter while a real formatter scope is live.
Factory sender/create_msg/libc memcpy execute; OSAL allocation/locks/transport
and C++ setup are stubs. The native formatter body and scheduling remain fixtures.
"""
import argparse
import hashlib
from elftools.elf.elffile import ELFFile
from audit_build_id_osal_headers import file_bytes
from pathlib import Path
import struct
import tempfile
from audit_native_inline_codec import attach
from audit_id_factory_sender import install_sender,ENTRY
from test_evf_selected_gamma import Scenario,component_modules,APWithCP,ap
from still_send_scope import OrdinarySend,SEND,X,SP
from factory_still_color_space import encode_record,RECORD_OFFSET
from test_still_identity import DEFAULTS,SEQ

class Host(APWithCP):
    def _on_code(self,m,addr,n,data):
        if getattr(self,'inline_running',False) and addr==self.bias+ENTRY:
            self.req_ptr=m.reg_read(X[1]);self.raw=bytes(m.mem_read(self.req_ptr,m.reg_read(X[2])))
            self.native_entries.append(self.req_ptr);return
        return super()._on_code(m,addr,n,data)

def run(folder,tmp,*,workspace=False):
    s=Scenario(*component_modules(folder),ap_type=Host);h=s.ap
    assert h.request(ap.REQ_PREVIEW,0)==0
    with (folder/'lib/appFw.so').open('rb') as f:
        elf=ELFFile(f)
        for va,n,digest in ((0x31c771c,12,'f5eea4903ecd392928c36ff93495c3957c95713f6b3ae8ab0f22669cb035d020'),
                            (0x3325bf0,48,'f49c75ee00bd96a2c5be69253453373d0b6e110bd0ebec1236ce7463b116d7f9'),
                            (0x32c79ac,8,'2b12ab9a1e9c54524d1eab81d59bda06f1e5800f6ac655731ba3d88de58f0c85')):
            assert hashlib.sha256(file_bytes(f,elf,va,n)).hexdigest()==digest
        f.seek(SEND);gate=f.read(4);f.seek(0x31c9590);entry=f.read(4)
    sender=OrdinarySend(h,gate,entry);attach(h,tmp,False,projector=True)
    restore=attach(s.cp,tmp,True)
    identity_at=s.cp.SCRATCH+0x4100
    assert s.cp.call(s.cp.syms['a9clut_cp_read_selection'],identity_at)
    identity=bytes(s.cp.mu.mem_read(identity_at,72))
    ws=h.scratch+0x26000
    h.syms['__inline_send']=h.syms['a9photo_send_workspace_call' if workspace else 'a9photo_send_inline']-h.bias
    packets=[];events=install_sender(folder,h,2640,lambda raw,src:packets.append((raw,src)))
    cases=[(43,True,0,0,True,0),(0,True,0,0,False,0),(43,True,11,11,False,0),(43,False,0,0,False,0)]
    if workspace:cases.extend((43,True,0,0,False,state) for state in (2,3,4))
    for suffix in ('open','retire'):h.syms['__ws_'+suffix]=h.syms['a9photo_send_workspace_'+suffix]-h.bias
    for epoch,ordinary,selector,base,want_tag,busy in cases:
        h.mu.mem_write(ws-4,b'\xa5'*4+struct.pack('<II',busy,epoch)+b'\xcd'*2640+b'\xa5'*4)
        if workspace and not busy:
            h.mu.mem_write(ws,bytes(8))
            assert h.call('__ws_open',ws,epoch)==int(epoch!=0)
        state_at_end=busy if busy else int(epoch!=0)
        h.native_entries=[];packets.clear();events.clear()
        original=h.scratch+0x23000
        def send():
            nonlocal state_at_end
            settings=h.scratch+0x18000;raw=bytes(h.mu.mem_read(settings,0xd88))
            batch=bytearray(sender.encode(raw));batch[RECORD_OFFSET:RECORD_OFFSET+12]=encode_record(raw)
            h.mu.mem_write(original,bytes(batch));h.inline_running=True
            h.mu.reg_write(X[5],0);h.mu.reg_write(X[6],settings);h.mu.reg_write(X[7],ws if workspace else epoch)
            before_sp=h.stack_top-0x400
            low=[before_sp];at=[0]
            def stack_sample(vm,pc,n,_):
                if nested[0]:return
                sp=vm.reg_read(SP)
                if sp<low[0]:low[0]=sp;at[0]=pc
            trace=h.mu.hook_add(ap.uc.UC_HOOK_CODE,stack_sample)
            reentered=[];nested=[False]
            def pause(vm,pc,n,_):
                reentered.append(True);vm.emu_stop()
            rh=h.mu.hook_add(ap.uc.UC_HOOK_CODE,pause,begin=h.bias+ENTRY,end=h.bias+ENTRY) if workspace and want_tag else None
            try:
                if rh is None:h.call('__inline_send',0x90030001,original,2640,0,0)
                else:
                    # Stop/resume at an instruction boundary, never recursively
                    # call emu_start from a Unicorn C callback.
                    for reg,value in zip(X[:5],(0x90030001,original,2640,0,0)):h.mu.reg_write(reg,value)
                    h.mu.reg_write(SP,before_sp);h.mu.reg_write(X[30],h.ret_sentinel)
                    h.mu.emu_start(h.bias+h.syms['__inline_send'],h.ret_sentinel,count=200000)
                    assert h.mu.reg_read(ap.A64.UC_ARM64_REG_PC)==h.bias+ENTRY
                    h.mu.hook_del(rh);rh=None
                    assert bytes(h.mu.mem_read(ws,4))==struct.pack('<I',2)
                    saved=h.mu.context_save();saved_raw=h.raw;saved_ptr=h.req_ptr
                    contents=bytes(h.mu.mem_read(ws,2648));inner=original+0x1000
                    h.mu.mem_write(inner,bytes(batch));h.stack_top-=0x10000;nested[0]=True
                    h.mu.reg_write(X[5],0);h.mu.reg_write(X[6],settings);h.mu.reg_write(X[7],ws)
                    try:h.call('__inline_send',0x90030001,inner,2640,0,0)
                    finally:h.stack_top+=0x10000;h.mu.context_restore(saved);nested[0]=False
                    assert h.native_entries==[saved_ptr,inner] and packets==[(bytes(batch),0x80020002)]
                    assert events==['alloc','source','copy','lock','send','unlock'] and bytes(h.mu.mem_read(ws,2648))==contents
                    h.stack_top-=0x10000;nested[0]=True
                    try:
                        h.call('__ws_retire',ws)
                        assert bytes(h.mu.mem_read(ws,4))==struct.pack('<I',4)
                        assert not h.call('__ws_open',ws,epoch+1)
                        assert bytes(h.mu.mem_read(ws+4,2644))==contents[4:]
                    finally:h.stack_top+=0x10000;h.mu.context_restore(saved);nested[0]=False
                    state_at_end=3
                    h.req_ptr=saved_ptr;h.raw=saved_raw;h.native_entries.clear();packets.clear();events.clear()
                    h.mu.emu_start(h.bias+ENTRY,h.ret_sentinel,count=200000)
                    assert h.mu.reg_read(ap.A64.UC_ARM64_REG_PC)==h.ret_sentinel
            finally:
                h.mu.hook_del(trace);h.inline_running=False
                if rh is not None:h.mu.hook_del(rh)
            if workspace and want_tag:assert reentered==[True]
            depth=before_sp-low[0]
            assert depth%16==0
            if workspace:
                assert depth<1536
                assert bytes(h.mu.mem_read(ws,8))==struct.pack('<II',state_at_end,epoch)
                assert bytes(h.mu.mem_read(ws-4,4))==bytes(h.mu.mem_read(ws+2648,4))==b'\xa5'*4
                if busy:assert bytes(h.mu.mem_read(ws+8,2640))==b'\xcd'*2640
            else:assert (depth<512) if not epoch else (depth>2644)
            print(f'Observed stack below adapter entry: {depth} B; epoch={epoch}, ordinary={ordinary}, selector={selector}; low PC={at[0]:#x}')
            assert h.mu.reg_read(SP)==before_sp and bytes(h.mu.mem_read(original,2640))==batch
            assert len(h.native_entries)==len(packets)==1 and packets[0][1]==0x80020002
            ptr=h.native_entries[0]
            assert (ptr!=original)==want_tag
            if want_tag:
                assert (ptr==ws+8 if workspace else before_sp-4096<=ptr<before_sp) and packets[0][0]!=batch
                # Actual Thumb codec verifies identity and CRC; just stripping
                # marker bytes could hide a mismatched or corrupt tag.
                assert restore(packets[0][0],epoch,identity)==(1,bytes(batch))
            else:assert packets[0][0]==batch
            assert events==['alloc','source','copy','lock','send','unlock']
            if workspace and want_tag:
                for old_epoch in (0,epoch-1,epoch):assert not h.call('__ws_open',ws,old_epoch)
                assert h.call('__ws_open',ws,epoch+1)==1
                assert not h.call('__ws_open',ws,epoch+2) # must explicitly retire first
                h.call('__ws_retire',ws);h.call('__ws_retire',ws)
                assert bytes(h.mu.mem_read(ws,8))==struct.pack('<II',3,epoch+1)
        sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,ordinary=ordinary,selector=selector,base=base,
                   during=send,apply=ordinary and selector==0,receive=False)
    print('PASS synchronous AP adapter:', 'workspace busy/reentrant fallback and retire/drain/reopen preserved the outer packet;' if workspace else 'stack copy isolated;', 'one factory send per invocation; native fallbacks keep original pointer; original bytes and SP preserved.')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('components',type=Path);p.add_argument('--workspace',action='store_true')
    args=p.parse_args()
    with tempfile.TemporaryDirectory() as d:run(args.components,Path(d),workspace=args.workspace)
