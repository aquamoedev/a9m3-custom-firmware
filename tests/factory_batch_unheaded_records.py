"""Two CP-dispatched records receive payload bytes without embedded headers.
Replay the exact late AP value slices for inputs 0/1 and the stock CP serial
selection. CP non-color handler bodies remain skipped; no complete mode replay.
"""
import hashlib
import struct
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as a
from factory_batch_header_inventory import build_headers
from factory_still_color_space import _AP,_AP_SHA
from factory_still_batch_receive import FactoryStillBatchReceive
from audit_build_id_osal_headers import file_bytes

SLICES=((0x33275e0,0x33275f0,'dd4b9fc0b4d6ac8e884e4e8968012f931226ccec1d1d934ac7ddb6e39b0f5ccb'),
 (0x3327664,0x332766c,'7efdbb836cd720d6c442eb5705c36c8632becf965f1a6d7ac43bebc716efa786'),
 (0x3327700,0x3327708,'070a29d3b8272852286f26af04317728b28fd06fb8c8d80f5dd47c483cae6cef'),
 (0x33276a0,0x33276ac,'a4a02497d6309bde2236a6a0a2b43cbd80cd5a81e1059c3bdb6c0d8075b6dc32'),
 (0x331c534,0x331c554,'771af6758ac489f732c6b2570e1c28774ff062e0e152fdc12dfe4f09848c1348'))
SETTINGS,FRAME=0x2000000,0x2002000

def late_values(initial,left,right):
    m=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    pages=set()
    with _AP.open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()==_AP_SHA
        f.seek(0);e=ELFFile(f)
        for lo,hi,sha in SLICES:
            data=file_bytes(f,e,lo,hi-lo);assert hashlib.sha256(data).hexdigest()==sha
            page=lo&~4095
            if page not in pages:m.mem_map(page,4096);pages.add(page)
            m.mem_write(lo,data)
    m.mem_map(SETTINGS,0x4000);buf=FRAME+0xb0;m.mem_write(buf,initial)
    m.mem_write(SETTINGS+0xd58,struct.pack('<I',left));m.mem_write(SETTINGS+0xa04,struct.pack('<I',right))
    for r,v in ((a.UC_ARM64_REG_X19,SETTINGS),(a.UC_ARM64_REG_X20,buf),(a.UC_ARM64_REG_X29,FRAME),(a.UC_ARM64_REG_SP,FRAME+0x1000)):m.reg_write(r,v)
    def guard(vm,pc,n,_):
        assert any(lo<=pc and pc+n<=hi for lo,hi,_ in SLICES),hex(pc)
    m.hook_add(UC_HOOK_CODE,guard)
    for lo,stop in ((0x33275e0,0x332766c),(0x33276a0,0x33276ac)):
        m.emu_start(lo,stop,count=60);assert m.reg_read(a.UC_ARM64_REG_PC)==stop
    return bytes(m.mem_read(buf,2640))

def check():
    initial=build_headers(0x12345678);rx=FactoryStillBatchReceive();result=[]
    for left,right in ((0,0),(0,1),(1,0),(1,1)):
        packet=late_values(initial,left,right);expected=bytearray(initial)
        expected[0xa24]=1-left;expected[0xa30]=1-right
        assert packet==expected
        selected=[r for r in rx.receive(packet).dispatch_order if r.command in (0x417c,0x4180)]
        assert [(r.command,r.packet_offset,r.header) for r in selected]==[(0x417c,0xa1c,bytes(8)),(0x4180,0xa28,bytes(8))]
        result.append(packet)
    print('PASS 4 late-value cases: only +A24/+A30 change; both embedded headers stay zero, CP serial dispatch still selects 417C/4180 by call sequence.')
    return result

if __name__=='__main__':check()
