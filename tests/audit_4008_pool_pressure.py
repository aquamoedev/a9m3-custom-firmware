"""Original 4008 allocation pressure reaches a kernel wait, not a null return.
One fabricated empty pool/queue with uncontended locks. Optional first allocation
is supplied to isolate pressure on the second message. No device or scheduler.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from factory_still_batch_receive import SETTINGS
from audit_4008_outbound import SPANS,REG,ALLOC,SEND,FREE
from audit_reply_pool_pressure import ALLOC as INNER,POOL_ALLOC,WAIT

RAM,STACK=0x04100000,0x0410f000
QUEUE,POOL,INPUT,OUTPUT=RAM+0x100,RAM+0x200,RAM+0x1000,RAM+0x3000

def run(second=False):
    image=STOCK.read_bytes();assert hashlib.sha256(image).hexdigest()==CP_SHA
    for lo,hi,digest in (*SPANS,(0x56906c,0x5690e0,'10635e5ae9ca8aa2610c076b4f58bfc2c660575682004b36ac47673d6ff9f7e7')):
        assert hashlib.sha256(image[lo-VA_BASE:hi-VA_BASE]).hexdigest()==digest
    vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    vm.mem_map(VA_BASE,(len(image)+4095)&~4095);vm.mem_write(VA_BASE,image)
    for lo,n in ((RAM,65536),(SETTINGS&~4095,8192),(0x1b03000,4096),(0x1bd4000,4096),(0x1b1d000,4096)):vm.mem_map(lo,n)
    def word(addr,value):vm.mem_write(addr,struct.pack('<I',value))
    word(QUEUE+0x18,POOL);word(POOL+0x10,0x1000)
    packet=struct.pack('<BBHI',5,0,0x4008,0)+bytes([9,3,0,0])+struct.pack('<I',0x12345678)
    vm.mem_write(INPUT,packet);word(SETTINGS+0x148,1)
    requested=[];outer=[];attempts=[];waits=[];sent=[];releases=[]
    def trace(m,pc,n,_):
        r=m.reg_read;w=m.reg_write
        if pc==ALLOC:
            assert r(REG[0])==0x90040193
            requested.append(r(REG[2]))
            if second and len(requested)==1:
                m.mem_write(OUTPUT-12,bytes(28));word(r(REG[1]),OUTPUT);w(REG[0],0)
            else:return # execute original retry policy
        elif pc==INNER:
            assert (r(REG[0]),r(REG[2]))==(0x90040193,16 if second else 12)
            outer.append(r(REG[3]));return
        elif pc==POOL_ALLOC:
            assert (r(REG[0]),r(REG[1]))==(POOL,128)
            attempts.append(r(REG[2]));return
        elif pc==WAIT:
            waits.append(r(REG[0]));m.emu_stop();return
        elif pc==SEND:
            assert second and (r(REG[0]),r(REG[1]))==(0x90040193,OUTPUT)
            sent.append(bytes(m.mem_read(OUTPUT,12)));w(REG[0],0)
        elif pc==FREE:releases.append((r(REG[0]),r(REG[1])));raise AssertionError('unexpected release before wait')
        elif pc==0xc863b8:
            assert r(REG[0])==0x193;w(REG[0],QUEUE)
        elif pc in (0x6487e0,0x64a0e4):w(REG[0],0)
        elif pc in (0xbdf3e2,0xbddfc4,0xbba6e2,0x5b9c3c,0xc861fa,0xc86256):pass
        else:return
        w(a.UC_ARM_REG_PC,r(a.UC_ARM_REG_LR))
    vm.hook_add(UC_HOOK_CODE,trace)
    vm.reg_write(REG[0],INPUT);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,RAM+0xf800|1)
    vm.emu_start(0x385875,0,count=20000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==WAIT and outer==[0,1] and attempts==[0,0,1] and waits==[0xffffffff],(hex(vm.reg_read(a.UC_ARM_REG_PC)),requested,outer,attempts,waits)
    assert requested==([12,16] if second else [12]) and not releases
    assert sent==([struct.pack('<BBHII',5,0,0xd003,0,0x12345678)] if second else [])
    assert bytes(vm.mem_read(INPUT,16))==packet
    assert bytes(vm.mem_read(SETTINGS+0x124,12))==bytes(12) # main handler has not resumed
    print('PASS 4008 pressure on', 'D006 after supplied D003' if second else 'D003', ': original retry reaches wait(-1); local settings not yet committed; input intact. No scheduler/deadlock claim.')

if __name__=='__main__':
    run();run(True)
