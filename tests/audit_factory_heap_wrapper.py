"""Execute original ARM allocator wrappers and locks, not the allocator core.
Heap descriptor, returned allocation, core identity and scheduling are fixture
inputs. Contention stops before WFE; it does not measure a real deadlock.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE

HEAP,LOCK=0x1b4e270,0x1c3cc44
STACK,END=0x400f000,0x4000000
R=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(13)]
RANGES=((0x66f5a0,0x66f5f0,'6775c5a7918c8d21fe70d1b1bd2c42163a36d16ad33a05af5c88a362273e3953'),
        (0x66f640,0x66f678,'eb2465ede4eb1375fde1460dc66a1af821522fa29b5e9e201ef4eb67dd5a39e1'),
        (0x66a498,0x66a528,'241fad31314f699dd6b6d6cce2baebd0c8b4a90ac3b3ec747b0cb7f02de3874e'),
        (0x66a5dc,0x66a650,'a65354dd29d422353930331a9fc8b87a464496257ed57b95ca60466490422f89'),
        (0x66a46c,0x66a498,'c6cbaff66625d489c0f538bfe01c3c930fc24241bd4abb86fc26b2cb9d621b98'))


def run():
    raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
    for lo,hi,sha in RANGES:assert hashlib.sha256(raw[lo-VA_BASE:hi-VA_BASE]).hexdigest()==sha
    vm=Uc(UC_ARCH_ARM,UC_MODE_ARM);vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A15)
    vm.mem_map(0x660000,0x10000);vm.mem_write(0x660000,raw[0x660000-VA_BASE:0x670000-VA_BASE])
    for lo,n in ((HEAP&~4095,4096),(LOCK&~4095,4096),(END,0x10000)):vm.mem_map(lo,n)
    def put(addr,*words):vm.mem_write(addr,struct.pack('<'+'I'*len(words),*words))
    def words(addr,n):return struct.unpack('<'+'I'*n,vm.mem_read(addr,4*n))
    calls=[];answer=0;waiting=[]
    def observe(m,pc,n,_):
        if pc in (0x66d1a0,0x66dd84):
            calls.append((pc,m.reg_read(R[0]),m.reg_read(R[1])))
            m.reg_write(R[0],answer);m.reg_write(a.UC_ARM_REG_PC,m.reg_read(a.UC_ARM_REG_LR))
        elif pc==0x66a50c:
            waiting.append(words(LOCK,2));m.emu_stop()
    vm.hook_add(UC_HOOK_CODE,observe)
    def invoke(pc,arg):
        calls.clear();waiting.clear();vm.reg_write(a.UC_ARM_REG_CPSR,0x13)
        vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END);vm.reg_write(R[0],arg)
        for i in range(4,12):vm.reg_write(R[i],0x12340000+i)
        vm.emu_start(pc,END,count=200)
        if not waiting:
            assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
            assert [vm.reg_read(R[i]) for i in range(4,12)]==[0x12340000+i for i in range(4,12)]
        return vm.reg_read(R[0])
    # Before heap construction malloc returns zero, without touching lock.
    put(HEAP,0);put(LOCK,0x12345678,99,77)
    assert invoke(0x66f5a0,3928)==0 and not calls and not waiting and words(LOCK,3)==(0x12345678,99,77)
    # Run the real lock initializer and discover this VM's core id getter.
    invoke(0x66a46c,LOCK);assert words(LOCK,2)==(255,0)
    core=invoke(0x66a528,0);descriptor=0x4200000;put(HEAP,descriptor)
    for answer in (0,0x5000000):
        assert invoke(0x66f5a0,3928)==answer and calls==[(0x66d1a0,descriptor,3928)]
        assert not waiting and words(LOCK,2)==(255,0)
    answer=0
    invoke(0x66f640,0x5000000);assert calls==[(0x66dd84,descriptor,0x5000000)] and words(LOCK,2)==(255,0)
    # Nested ownership is balanced; a lock held by another core waits.
    put(LOCK,core,2,0x80);invoke(0x66f5a0,3928)
    assert words(LOCK,3)==(core,2,0x80) and len(calls)==1
    put(LOCK,(core+1)&15,1,0x80);invoke(0x66f5a0,3928)
    assert waiting and not calls
    # Unlike malloc, free has no zero-heap gate. Stop/model its core boundary:
    # never claim a pointer is safe to free after the allocator lifetime ended.
    put(HEAP,0);invoke(0x66a46c,LOCK);invoke(0x66f640,0x5000000)
    assert calls==[(0x66dd84,0,0x5000000)]
    print('PASS factory ARM wrappers: no-heap malloc returns NULL, size 3928 forwarded, success/NULL unlock, nested lock balanced, contention reaches WFE, free lacks heap-ready guard.')

if __name__=='__main__':run()
