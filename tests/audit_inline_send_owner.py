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

def run(folder,tmp):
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
    h.syms['__inline_send']=h.syms['a9photo_send_inline']-h.bias
    packets=[];events=install_sender(folder,h,2640,lambda raw,src:packets.append((raw,src)))
    for epoch,ordinary,selector,base,want_tag in ((43,True,0,0,True),(0,True,0,0,False),(43,True,11,11,False),(43,False,0,0,False)):
        h.native_entries=[];packets.clear();events.clear()
        original=h.scratch+0x23000
        def send():
            settings=h.scratch+0x18000;raw=bytes(h.mu.mem_read(settings,0xd88))
            batch=bytearray(sender.encode(raw));batch[RECORD_OFFSET:RECORD_OFFSET+12]=encode_record(raw)
            h.mu.mem_write(original,bytes(batch));h.inline_running=True
            h.mu.reg_write(X[5],0);h.mu.reg_write(X[6],settings);h.mu.reg_write(X[7],epoch)
            before_sp=h.stack_top-0x400
            low=[before_sp];at=[0]
            def stack_sample(vm,pc,n,_):
                sp=vm.reg_read(SP)
                if sp<low[0]:low[0]=sp;at[0]=pc
            trace=h.mu.hook_add(ap.uc.UC_HOOK_CODE,stack_sample)
            try:h.call('__inline_send',0x90030001,original,2640,0,0)
            finally:
                h.mu.hook_del(trace);h.inline_running=False
            depth=before_sp-low[0]
            assert depth%16==0
            assert (depth<512) if not epoch else (depth>2644)
            print(f'Observed stack below adapter entry: {depth} B; epoch={epoch}, ordinary={ordinary}, selector={selector}; low PC={at[0]:#x}')
            assert h.mu.reg_read(SP)==before_sp and bytes(h.mu.mem_read(original,2640))==batch
            assert len(h.native_entries)==len(packets)==1 and packets[0][1]==0x80020002
            ptr=h.native_entries[0]
            assert (ptr!=original)==want_tag
            if want_tag:
                assert before_sp-4096<=ptr<before_sp and packets[0][0]!=batch
                # Actual Thumb codec verifies identity and CRC; just stripping
                # marker bytes could hide a mismatched or corrupt tag.
                assert restore(packets[0][0],epoch,identity)==(1,bytes(batch))
            else:assert packets[0][0]==batch
            assert events==['alloc','source','copy','lock','send','unlock']
        sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,ordinary=ordinary,selector=selector,base=base,
                   during=send,apply=ordinary and selector==0,receive=False)
    print('PASS synchronous AP adapter: one factory send, stack copy only for eligible source, native fallbacks keep original pointer; original bytes and SP preserved.')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('components',type=Path)
    with tempfile.TemporaryDirectory() as d:run(p.parse_args().components,Path(d))
