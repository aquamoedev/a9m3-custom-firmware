"""Native lazy queue lookup/create, with explicit block allocator and lock stubs.
No device, real heap, threads or notification. Tests table publication rather
than inventing a queue-return pointer; existing objects are never reinitialized.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE

ENTRY,STOP=0xc863b8,0xc86652
TABLE,COUNTS=0x14b6ac0,0x1bd7180
RAM,STACK,END=0x04100000,0x0410f000,0x04110000
ALLOC,FREE,LOCK,UNLOCK,INIT=0x5ba688,0x5ba7e4,0xc861fa,0xc86256,0xc861f4
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(4)]


def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 assert hashlib.sha256(raw[ENTRY-VA_BASE:0xc86654-VA_BASE]).hexdigest()=='4cc17ead717a6e5b8a573bef66b909d8073b72c690047f3561e7532f87a9f5f5'
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A15);pages=set()
 def mapping(lo,hi):
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
 for lo,hi in ((ENTRY,STOP),(0x6757b4,0x6758ec)):
  mapping(lo,hi);vm.mem_write(lo,raw[lo-VA_BASE:hi-VA_BASE])
 for lo,n in ((TABLE,0x210),(COUNTS,32),(RAM,0x12000),(ALLOC,4),(FREE,4)):
  mapping(lo,lo+n)
 def word(addr,v):vm.mem_write(addr,struct.pack('<I',v))
 def get(addr):return struct.unpack('<I',vm.mem_read(addr,4))[0]
 def slot(q):
  if q<=63:return TABLE+8+q*4
  # Seed three retained pointer levels independently of constructor behavior.
  root=TABLE+0x110+((q>>9)&63)*4
  word(root,RAM+0x6000);word(RAM+0x6000+((q>>6)&7)*4,RAM+0x6100)
  word(RAM+0x6100+((q>>3)&7)*4,RAM+0x6200)
  return RAM+0x6200+(q&7)*4
 cases=0
 for q in (1,63,64,0x193,0x2193,0x4193,0x6193):
  for scenario in ('existing','publish-under-lock','create','fail-first','fail-second','fail-index'):
   if q<=63 and scenario=='fail-index':continue
   vm.mem_write(TABLE,bytes(0x210));vm.mem_write(COUNTS,bytes(32));vm.mem_write(RAM,bytes(0x7000))
   saved_queue=RAM+0x5000;sentinel=bytes(range(32));vm.mem_write(saved_queue,sentinel)
   cell=slot(q) if scenario in ('existing','publish-under-lock') else None
   if scenario=='existing':word(cell,saved_queue)
   events=[];allocated=[];freed=[];expected_lock=TABLE if q<=63 else TABLE+0x108
   def code(m,pc,n,_):
    rd=m.reg_read;wr=m.reg_write
    if pc==ALLOC:
     assert (rd(REG[0]),rd(REG[1]))==(0,0);events.append('alloc')
     ordinal=events.count('alloc')
     failed=(scenario=='fail-first' and ordinal==1) or (scenario=='fail-second' and ordinal==2) or (scenario=='fail-index' and ordinal==3)
     ptr=0 if failed else RAM+0x1000+ordinal*0x100
     if ptr:m.mem_write(ptr,b'\xa5'*64);allocated.append(ptr)
     wr(REG[0],ptr)
    elif pc==FREE:
     assert rd(REG[0]) in allocated;freed.append(rd(REG[0]));events.append('free');wr(REG[0],0)
    elif pc==LOCK:
     assert rd(REG[0])==expected_lock;events.append('lock')
     if scenario=='publish-under-lock':word(cell,saved_queue)
     wr(REG[0],0)
    elif pc==UNLOCK:
     assert rd(REG[0])==expected_lock;events.append('unlock');wr(REG[0],0)
    elif pc==INIT:
     assert rd(REG[0])==allocated[1];assert bytes(m.mem_read(allocated[1],8))==bytes(8)
     events.append('init');wr(REG[0],0) # native lock initialization not executed
    elif ENTRY<=pc and pc+n<=STOP or 0x6757b4<=pc and pc+n<=0x6758ec:return
    else:raise AssertionError(('unexamined code',hex(pc)))
    wr(a.UC_ARM_REG_PC,rd(a.UC_ARM_REG_LR))
   h=vm.hook_add(UC_HOOK_CODE,code)
   def invoke():
    vm.reg_write(REG[0],q);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
    vm.emu_start(ENTRY|1,END,count=4000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
    return vm.reg_read(REG[0])
   try:
    result=invoke()
    if scenario in ('existing','publish-under-lock'):
     assert result==saved_queue and bytes(vm.mem_read(saved_queue,32))==sentinel
     assert events==([] if scenario=='existing' else ['lock','unlock']) and not allocated
    elif scenario=='create':
     assert result==allocated[0] and len(allocated)==(2 if q<=63 else 5) and not freed
     expected=bytearray(32);expected[0]=1 if q&0xe000==0x4000 else 8 if q&0xe000==0x6000 else 0
     struct.pack_into('<I',expected,28,allocated[1]);assert bytes(vm.mem_read(result,32))==expected
     assert get(COUNTS)==1 and get(COUNTS+16)==(0 if q<=63 else 3)
     before=list(events);assert invoke()==result and events==before # retained lookup does no work
    else:
     assert result==0 and get(COUNTS)==0
     assert freed==([] if scenario=='fail-first' else [allocated[0]] if scenario=='fail-second' else [allocated[1],allocated[0]])
    cases+=1
   finally:vm.hook_del(h)
 print(f'PASS {cases} native queue lookups: existing fast path, locked recheck, direct/multilevel creation, queue/lock/index allocation failures and rollback; retained lookup has no allocation. Allocation/locks supplied; consumer startup not observed.')

if __name__=='__main__':check()
