"""Follow the AP's own BUILD_ID request into the factory no-waiter sender.
Exercise the native send wrapper and create_msg (including real OSAL source
setter and the extraction's libc memcpy). Model successful allocation, uncontended lock, value-less
C++ setup/cleanup and the send/receive transport. Not a physical queue test.
"""
import argparse
from ctypes import c_int32
import hashlib
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile
from audit_build_id_osal_headers import BIAS, OSAL, LIB, file_bytes, install_readers
from audit_cp_receiver_handoff import handoff
from factory_still_job_buffers import STOCK, CP_SHA
from test_evf_selected_gamma import component_modules,ap,cp

ENTRY=0x33258d0
LIBC=ap.ROOT.parent/'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha7_unpacked/lib/libc-2.25.so'
LIBC_BASE=0x51000000
class NativeSend(ap.ApUnicornHarness):
    def _on_code(self,m,addr,size,data):
        if addr==self.bias+ENTRY and not getattr(self,'batch_mode',False):
            reg=m.reg_read; A=ap.A64
            assert [reg(r) for r in (A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X2,A.UC_ARM64_REG_X3,A.UC_ARM64_REG_X4,A.UC_ARM64_REG_X5)]==[0x90030001,32,0,0,0]
            self.req_ptr=reg(A.UC_ARM64_REG_X1); self.raw=bytes(m.mem_read(self.req_ptr,32));return
        if addr!=self.bias+ENTRY:return super()._on_code(m,addr,size,data)


def install_sender(folder,h,size,on_send,*,received_headers=True):
    m=h.mu
    so=folder/'lib/appFw.so'
    if received_headers:install_readers(h,so)
    def mapped(addr):
        if not any(lo<=addr<=hi for lo,hi,_ in m.mem_regions()):m.mem_map(addr&~4095,4096)
    with so.open('rb') as f, LIB.open('rb') as g:
        ef,lib=ELFFile(f),ELFFile(g)
        for va,n,sha in [(ENTRY,0x3325b74-ENTRY,None),(0x338fe60,0x90,'0a81c83405b75b967aa28f46ce00f8d1ab5eb80d956e0ec1353305392d04716a')]:
            buf=file_bytes(f,ef,va,n); mapped(BIAS+va);m.mem_write(BIAS+va,buf)
            m.ctl_remove_cache(BIAS+va,BIAS+va+n) # may replace an already executed RET stub
            if sha:assert hashlib.sha256(buf).hexdigest()==sha
        assert hashlib.sha256(file_bytes(f,ef,0x3325a48,60)).hexdigest()=='92443c6e37aff58ac1d00c6caa8c78554066d44e8882ee97cfd60bb236d29672'
        # Source-only: use the actual OSAL exported function, at its PLT boundary.
        setter,=lib.get_section_by_name('.dynsym').get_symbol_by_name('osal_set_msg_src')
        code=setter['st_value'];mapped(OSAL+code);m.mem_write(OSAL+code,file_bytes(g,lib,code,setter['st_size']))
    with LIBC.open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()=='f9104526eb7e5d2ea533c1a209bb0b83e69367f569e4c966895c8e106e6382c9'
        f.seek(0);libc=ELFFile(f);symbol,=libc.get_section_by_name('.dynsym').get_symbol_by_name('memcpy')
        copy=LIBC_BASE+symbol['st_value'];n=symbol['st_size'];mapped(copy);mapped(copy+n-1)
        m.mem_write(copy,file_bytes(f,libc,symbol['st_value'],n))
    mapped(BIAS+0x5488b68)
    A=ap.A64; reg=m.reg_read; x0,x1,x2,x3=A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X1,A.UC_ARM64_REG_X2,A.UC_ARM64_REG_X3
    payload=h.scratch+0x21000; events=[]
    def external(vm,addr,n,_):
        va=addr-BIAS; ret=0
        if va==0x32f1908: vm.mem_write(reg(x0),bytes(16))
        elif va==0x17bd760: ret=h.scratch+0x20000
        elif va==0x17bdcb0:
            assert (reg(x0),reg(x2),reg(x3))==(0x90030001,size,1)
            vm.mem_write(reg(x1),struct.pack('<Q',payload));vm.mem_write(payload-12,struct.pack('<II',0,size));events.append('alloc')
        elif va==0x17bb340:
            assert (reg(x0),reg(x1))==(payload,0x80020002);events.append('source');vm.reg_write(A.UC_ARM64_REG_PC,OSAL+code);return
        elif va==0x17bb130:
            assert (reg(x0),reg(x1),reg(x2))==(payload,h.req_ptr,size);events.append('copy');vm.reg_write(A.UC_ARM64_REG_PC,copy);return
        elif va==0x18fe24c:
            assert reg(x0)==BIAS+0x8de43a0;events.append('lock')
            if getattr(h,'batch_mode',False):
                assert bytes(vm.mem_read(payload,size))==h.raw
                vm.mem_write(h.req_ptr,b'\xcc'*size)  # after memcpy returned, before send
        elif va==0x17bc780:
            assert (reg(x0),reg(x1))==(0x90030001,payload)
            src,length=struct.unpack('<II',m.mem_read(payload-12,8));raw=bytes(m.mem_read(payload,length))
            assert raw==h.raw and length==size and src==0x80020002
            on_send(raw,src);events.append('send')
        elif va==0x18fe278:events.append('unlock')
        vm.reg_write(x0,ret);vm.reg_write(A.UC_ARM64_REG_PC,reg(A.UC_ARM64_REG_X30))
    for va in (0x32f1908,0x17bd760,0x17be1b0,0x2f00158,0x32e17d8,0x17bdcb0,0x17bb340,0x17bb130,0x18fe24c,0x17bc780,0x18fe278,0x2effd9c,0x32efcd4):
        mapped(BIAS+va);m.hook_add(ap.uc.UC_HOOK_CODE,external,begin=BIAS+va,end=BIAS+va)
    return events


def run(folder):
    c,a=component_modules(folder);h=NativeSend(*a,BIAS,{})
    p=cp.CpUnicornHarness(*c,synthetic_gamma=True);p.call(p.syms['a9clut_cp_boot_init'])
    expected=bytes.fromhex(json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))['cpapp']['build_id'])
    stock=STOCK.read_bytes();assert hashlib.sha256(stock).hexdigest()==CP_SHA
    def deliver(raw,src):
        assert raw[:4]==bytes.fromhex('050bf041')
        _,msg,from_q=handoff(stock,raw,src);assert p.receive_ipc(msg,source=from_q)==1
        dst,reply=p.replies[0];assert len(p.replies)==1 and dst==src and reply[16:]==expected
        h.mu.mem_write(h.reply_buf-12,struct.pack('<II',0x90030001,32));h.mu.mem_write(h.reply_buf,reply);h.have_ack=True
    events=install_sender(folder,h,32,deliver)
    out=h.scratch+0x6000;rc=c_int32(h.call('a9clut_ap_read_cp_build_id',out)).value
    assert rc==0 and bytes(h.mu.mem_read(out,16))==expected
    assert events==['alloc','source','copy','lock','send','unlock'],events
    print(folder.name,events,'matched original AP request bytes at send; CP replied to its observed source; AP received',expected.hex())

if __name__=='__main__':
    ps=argparse.ArgumentParser(description=__doc__);ps.add_argument('components',type=Path);run(ps.parse_args().components)
