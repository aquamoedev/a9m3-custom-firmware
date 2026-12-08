"""One received 0x4063 through the factory receiver, dispatcher and release call.
The queue and kernel primitives are stubs; serial color demultiplexing is a
separate test. Observe the original payload vs a caller-owned substituted copy,
not actual frees, exclusive ownership or absence of internal pointer escapes.
"""
import hashlib
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import arm_const as arm
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from factory_still_batch_receive import _example_packet

START,RX,DISPATCH,RELEASE=0x504d94,0x5bb540,0x38e2ac,0x5bb498
Q,SRC=0x90030001,0x80020002
RAM=0x4200000
ORIGINAL,COPY,STACK=RAM+0x100,RAM+0x1100,RAM+0xf000
R0,R1,PC,LR=(getattr(arm,'UC_ARM_REG_'+r) for r in ('R0','R1','PC','LR'))

def run(image, substitute):
    vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    vm.mem_map(VA_BASE,(len(image)+4095)&~4095);vm.mem_write(VA_BASE,image)
    vm.mem_map(RAM,65536)
    for page in (0x190a000,0x1b03000,0x16b7000,0x16b8000,0x1bc8000):vm.mem_map(page,4096)
    data=_example_packet();expected=COPY if substitute else ORIGINAL
    for addr in (ORIGINAL,COPY):
        vm.mem_write(addr-12,struct.pack('<II',SRC,len(data)));vm.mem_write(addr,data)
    seen=[];sps=[]
    def observe(m,pc,n,_):
        r=m.reg_read; w=m.reg_write
        if pc==RX:
            assert r(R0)==Q and r(arm.UC_ARM_REG_R2)==0xffffffff
            sps.append(r(arm.UC_ARM_REG_SP))
            if seen:
                seen.append('next_receive');m.emu_stop();return
            m.mem_write(r(R1),struct.pack('<I',ORIGINAL));seen.append('receive')
        elif pc==DISPATCH:
            assert (r(R0),r(R1))==(ORIGINAL,SRC)
            if substitute:w(R0,COPY)  # control only, never change the receiver stack slot
            seen.append('dispatch');return
        elif pc in (0x95b876,0x38e10c,0x95a11a):
            assert r(R0)==expected
            seen.append({0x95b876:'pre_callback',0x38e10c:'handler',0x95a11a:'batch'}[pc])
            if pc!=0x95a11a:return
        elif pc==0xa1e4de:
            seen.append('post_flag');return
        elif pc==RELEASE:
            assert (r(R0),r(R1))==(Q,ORIGINAL);seen.append('release')
        elif pc in (0x659a2c,0x638c70,0x638814,0xbba6cc):pass
        else:return
        w(R0,0);w(PC,r(LR))
    vm.hook_add(UC_HOOK_CODE,observe);vm.reg_write(arm.UC_ARM_REG_SP,STACK)
    vm.emu_start(START|1,0,count=10000)
    assert seen==['receive','dispatch','pre_callback','handler','batch','post_flag','release','next_receive'],seen
    assert sps[0]==sps[1] and vm.reg_read(PC)==RX
    assert vm.mem_read(0x1bc83b0,1)==b'\1'
    print(('private copy control' if substitute else 'unmodified'),seen,'release(Q, original)')

if __name__=='__main__':
    image=STOCK.read_bytes();assert hashlib.sha256(image).hexdigest()==CP_SHA
    for lo,hi,want in ((START,0x504e58,'8123b0581bd24f36e9d2e5c16d1ffb2c5ab0e30a1ec56093be7e0fef27165127'),
                       (0x13a9bbc,0x13a9bd0,'0c40c7ae0d3f60985fcd1b0767f47cc8ebedde178857e5581a8be6283260b9c5')):
        assert hashlib.sha256(image[lo-VA_BASE:hi-VA_BASE]).hexdigest()==want
    run(image,False);run(image,True)
