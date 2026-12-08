"""Exact factory 415F copy paths, including partially initialized stack words.
No device, no logger: only categories 0..6 with diagnostics disabled. Semantic
names and downstream use of the three copied padding bytes remain unknown.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from factory_still_batch_receive import SETTINGS

ENTRY,STOP=0x38b4c4,0x38b5bc
RAM,STACK,END=0x04100000,0x04103000,0x04104000
DEST={1:0xda4,2:0xdb8,3:0xdcc,4:0xdf4,5:0xe08,6:0xe1c}

def check():
    raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
    code=raw[ENTRY-VA_BASE:STOP-VA_BASE]
    assert hashlib.sha256(code).hexdigest()=='3467a9314fa200474683fb5681d2a5acc3f2252b0349b8fab3e6bc9d1b1e75c1'
    vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    for lo,n in ((ENTRY&~4095,4096),(RAM,0x5000),(SETTINGS&~4095,8192),(0x1b03000,4096)):vm.mem_map(lo,n)
    vm.mem_write(ENTRY,code);vm.mem_protect(ENTRY&~4095,4096,5)
    stores=[]
    def guard(m,pc,n,_):
        assert ENTRY<=pc<STOP,hex(pc)
    def write(m,t,addr,n,value,u):
        if not STACK-4096<=addr<STACK:stores.append((addr,n,value))
    vm.hook_add(UC_HOOK_CODE,guard);vm.hook_add(UC_HOOK_MEM_WRITE,write)
    results={}
    for poison in (0x00,0xa5):
        for left in range(7):
            for right in range(7):
                packet=bytes(8)+bytes([left,0x11,2,3,4,5,right,0x22,7,8,9,10])
                vm.mem_write(RAM,packet);vm.mem_write(STACK-4096,bytes([poison])*4096)
                vm.mem_write(SETTINGS,b'\xcd'*0xef4);stores.clear()
                vm.reg_write(a.UC_ARM_REG_R0,RAM);vm.reg_write(a.UC_ARM_REG_LR,END|1);vm.reg_write(a.UC_ARM_REG_SP,STACK)
                vm.emu_start(ENTRY|1,END,count=1000)
                assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
                expected=bytearray(b'\xcd'*0xef4)
                for category,values in ((left,(0x11,2,3,4,5)),(right,(0x22,7,8,9,10))):
                    if not category:continue
                    # First member uses STRB, remaining four use STR. Upper
                    # three bytes of that first stack word are not initialized.
                    body=bytes([values[0]])+bytes([poison])*3+struct.pack('<4I',*values[1:])
                    expected[DEST[category]:DEST[category]+20]=body
                    if category>=4:expected[0xde0:0xdf4]=body
                got=bytes(vm.mem_read(SETTINGS,0xef4));assert got==expected,(poison,left,right)
                assert all(SETTINGS<=addr and addr+n<=SETTINGS+0xef4 for addr,n,_ in stores)
                assert bytes(vm.mem_read(RAM,20))==packet
                results[poison,left,right]=got
    assert results[0,0,0]==results[0xa5,0,0]
    assert results[0,1,1]!=results[0xa5,1,1]
    print('PASS 98 category/stack cases: sequential 20-byte copies, second record wins collisions; categories 4..6 also update common slot. Three stack-dependent bytes copied per active record; not a fully initialized value object.')

if __name__=='__main__':check()
