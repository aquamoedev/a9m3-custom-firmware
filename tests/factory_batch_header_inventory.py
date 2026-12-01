"""Run the whole factory AP initialization up to its first value encoder.
This covers the whole header-initialization phase, not only nine color records.
Two CP-dispatched records have zero embedded headers at this phase.
No claim that zero-valued records form a valid full settings invocation.
"""
from pathlib import Path
import hashlib
import struct
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as a
from factory_still_batch_receive import FactoryStillBatchReceive,_example_packet
from factory_still_color_space import _AP,_AP_SHA
from audit_id_factory_sender import LIBC
from audit_build_id_osal_headers import file_bytes

ENTRY,STOP=0x3325bf0,0x3326598
SETTINGS,STACK,LIBBASE=0x2000000,0x2010000,0x50000000

def build_headers(sequence):
    m=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    m.mem_map(ENTRY&~4095,0x2000);m.mem_map(0x17ba000,4096);m.mem_map(SETTINGS,0x20000)
    with _AP.open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()==_AP_SHA
        f.seek(0);e=ELFFile(f);code=file_bytes(f,e,ENTRY,STOP-ENTRY)
        assert hashlib.sha256(code).hexdigest()=='d7ac4f587d3d60f21a1597e11d2828eb0e50ba7cc980b112f32648dc49f519b8'
        m.mem_write(ENTRY,code)
    with LIBC.open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()=='f9104526eb7e5d2ea533c1a209bb0b83e69367f569e4c966895c8e106e6382c9'
        f.seek(0);e=ELFFile(f);sym,=e.get_section_by_name('.dynsym').get_symbol_by_name('memset')
        start=LIBBASE+sym['st_value'];n=sym['st_size'];page=start&~4095
        m.mem_map(page,((start+n+4095)&~4095)-page)
        m.mem_write(start,file_bytes(f,e,sym['st_value'],n))
    calls=[]
    def enter(vm,pc,n,_):
        if pc==0x17bafe0:
            args=tuple(vm.reg_read(r) for r in (a.UC_ARM64_REG_X0,a.UC_ARM64_REG_X1,a.UC_ARM64_REG_X2))
            assert args[1:]==(0,2640);calls.append(args);vm.reg_write(a.UC_ARM64_REG_PC,start)
        elif not (ENTRY<=pc<STOP or start<=pc<start+n_mem):
            raise AssertionError(('unexpected initialization code',hex(pc)))
    n_mem=n
    m.mem_write(SETTINGS,struct.pack('<I',sequence));m.mem_write(STACK-0x2000,b'\xa5'*0x2000)
    m.reg_write(a.UC_ARM64_REG_SP,STACK);m.reg_write(a.UC_ARM64_REG_X0,SETTINGS);m.reg_write(a.UC_ARM64_REG_X1,SETTINGS+0x1000)
    m.hook_add(UC_HOOK_CODE,enter);m.emu_start(ENTRY,STOP,count=5000)
    assert m.reg_read(a.UC_ARM64_REG_PC)==STOP and len(calls)==1
    frame=m.reg_read(a.UC_ARM64_REG_X29);buf=m.reg_read(a.UC_ARM64_REG_X20)
    assert buf==frame+0xb0 and m.reg_read(a.UC_ARM64_REG_SP)==STACK-0xbc0
    return bytes(m.mem_read(buf,2640))

def check():
    # Native CP serial dispatcher supplies the record offsets/commands. All
    # non-color handlers are skipped by that earlier bounded receiver replay.
    records=FactoryStillBatchReceive().receive(_example_packet()).dispatch_order
    b=build_headers(0x12345678)
    expected=bytearray(2640);struct.pack_into('<BBHI',expected,0,5,0,0x4063,0x12345678)
    deferred={0x417c:0xa1c,0x4180:0xa28}
    for r in records:
        if r.command in deferred:
            assert r.packet_offset==deferred[r.command]
        else:struct.pack_into('<BBHI',expected,r.packet_offset,5,0,r.command,0)
    # These are observed pre-encoder constants, not invented defaults for a
    # complete camera mode. Their semantic interpretation is not needed here.
    for offset,value in ((0x144,5),(0x17c,1),(0x270,1),(0x2a0,1),(0x368,1),
                         (0x46c,2),(0x49c,2),(0x54c,1),(0x7e0,1)):expected[offset]=value
    assert b==expected,[(i,x,y) for i,(x,y) in enumerate(zip(b,expected)) if x!=y][:16]
    assert len(records)==196 and len({r.packet_offset for r in records})==196
    print('PASS entire AP initialization: 194 headers match CP dispatch, 2 deferred headers still zero, 9 fixed bytes; native memset executed. Later value encoders NOT executed.')
    return b,records

if __name__=='__main__':check()
