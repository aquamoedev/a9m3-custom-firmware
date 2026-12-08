"""Join native empty-table queue creation and two sends. Blocks/locks/notify
are supplied; original table publication, clearing and linked enqueue execute.
Native polling receive executes; no command consumer, scheduler, real block
allocator, frees or device transport.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from audit_native_queue_lookup import TABLE,COUNTS,ENTRY as LOOKUP,STOP as LOOKUP_END,ALLOC,FREE,LOCK,UNLOCK,INIT
from audit_native_send_ownership import ENTRY,END_CODE

RAM,STACK,END=0x04100000,0x0410f000,0x04110000
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(4)]
RECEIVE,RECEIVE_END=0x5bb540,0x5bb774

def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 assert hashlib.sha256(raw[ENTRY-VA_BASE:END_CODE-VA_BASE]).hexdigest()=='bab6e308bb1c52a9c898c3bed6482246757018191efed3f8e0060b1df3c14fc9'
 assert hashlib.sha256(raw[LOOKUP-VA_BASE:0xc86654-VA_BASE]).hexdigest()=='4cc17ead717a6e5b8a573bef66b909d8073b72c690047f3561e7532f87a9f5f5'
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A15);pages=set()
 def mapping(lo,hi):
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
 assert hashlib.sha256(raw[RECEIVE-VA_BASE:0x5bb778-VA_BASE]).hexdigest()=='334fff952269489da386b8d5440a9e574d7bfbed8d872c25aa510648f12f9b18'
 for lo,hi in ((ENTRY,END_CODE),(LOOKUP,LOOKUP_END),(0x6757b4,0x6758ec),(RECEIVE,RECEIVE_END)):
  mapping(lo,hi);vm.mem_write(lo,raw[lo-VA_BASE:hi-VA_BASE])
 for lo,n in ((RAM,0x12000),(TABLE,0x210),(COUNTS,32),(ALLOC,4),(FREE,4)):mapping(lo,lo+n)
 def word(addr,value):vm.mem_write(addr,struct.pack('<I',value))
 def get(addr):return struct.unpack('<I',vm.mem_read(addr,4))[0]
 for q in (1,0x193):
  vm.mem_write(TABLE,bytes(0x210));vm.mem_write(COUNTS,bytes(32))
  blocks=[];events=[];lock_stack=[];dst=0x90040000|q
  table_lock=TABLE if q<=63 else TABLE+0x108
  def hook(m,pc,n,_):
   rd=m.reg_read;wr=m.reg_write
   if pc==ALLOC:
    assert (rd(REG[0]),rd(REG[1]))==(0,0)
    ptr=RAM+0x4000+len(blocks)*0x100;blocks.append(ptr);m.mem_write(ptr,b'\xa5'*64)
    events.append('allocate');wr(REG[0],ptr)
   elif pc==FREE:raise AssertionError('successful create/send unexpectedly frees a block')
   elif pc in (LOCK,UNLOCK):
    obj=rd(REG[0]);assert obj==table_lock or (len(blocks)>=2 and obj==blocks[1])
    if pc==LOCK:lock_stack.append(obj);events.append('table-lock' if obj==table_lock else 'queue-lock')
    else:
     assert lock_stack.pop()==obj;events.append('table-unlock' if obj==table_lock else 'queue-unlock')
    wr(REG[0],0)
   elif pc==INIT:
    assert rd(REG[0])==blocks[1] and bytes(m.mem_read(blocks[1],8))==bytes(8)
    events.append('initialize-lock');wr(REG[0],0)
   elif pc==0xc866b0:
    assert rd(REG[0])==blocks[0] and lock_stack==[blocks[1]]
    events.append('notify');wr(REG[0],0)
   elif pc==LOOKUP:
    assert rd(REG[0])==q;events.append('lookup');return
   elif RECEIVE<=pc and pc+n<=RECEIVE_END or ENTRY<=pc and pc+n<=END_CODE or LOOKUP<=pc and pc+n<=LOOKUP_END or 0x6757b4<=pc and pc+n<=0x6758ec:return
   else:raise AssertionError(('unexamined code',hex(pc)))
   wr(a.UC_ARM_REG_PC,rd(a.UC_ARM_REG_LR))
  h=vm.hook_add(UC_HOOK_CODE,hook)
  messages=[]
  try:
   for index in range(2):
    ptr=RAM+0x1000+index*0x100;messages.append(ptr)
    payload=bytes([0x41+index])*16;vm.mem_write(ptr-24,b'\xa5'*24+payload);vm.mem_write(ptr-15,b'\0')
    before_events=len(events);before_blocks=len(blocks)
    vm.reg_write(REG[0],dst);vm.reg_write(REG[1],ptr);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
    vm.emu_start(ENTRY|1,END,count=5000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(REG[0])==0 and vm.reg_read(a.UC_ARM_REG_SP)==STACK
    assert not lock_stack and get(COUNTS)==1 and len(blocks)==(2 if q<=63 else 5)
    assert get(COUNTS+16)==(0 if q<=63 else 3)
    assert get(blocks[0]+8)==messages[0]-24 and get(blocks[0]+12)==ptr-24 and get(ptr-24)==0
    if index:
     assert len(blocks)==before_blocks and events[before_events:]==['lookup','queue-lock','notify','queue-unlock']
     assert get(messages[0]-24)==ptr-24
    else:assert events[-3:]==['queue-lock','notify','queue-unlock'] and 'initialize-lock' in events
    for k,msg in enumerate(messages):assert bytes(vm.mem_read(msg,16))==bytes([0x41+k])*16
   # Dereference the published index structure, not the allocator's return.
   cell=TABLE+8+q*4 if q<=63 else get(get(get(TABLE+0x110+((q>>9)&63)*4)+((q>>6)&7)*4)+((q>>3)&7)*4)+(q&7)*4
   assert get(cell)==blocks[0]
   result=RAM+0x2000;initial_allocs=len(blocks)
   for index in range(3):
    word(result,0xdeadbeef);before_events=len(events)
    vm.reg_write(REG[0],dst);vm.reg_write(REG[1],result);vm.reg_write(REG[2],0) # poll, never wait
    vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
    vm.emu_start(RECEIVE|1,END,count=5000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
    assert not lock_stack and len(blocks)==initial_allocs
    assert events[before_events:]==['lookup','queue-lock','queue-unlock']
    if index<2:
     assert vm.reg_read(REG[0])==0 and get(result)==messages[index]
     assert bytes(vm.mem_read(get(result),16))==bytes([0x41+index])*16
     assert get(blocks[0]+8)==(messages[1]-24 if index==0 else 0)
    else:
     assert vm.reg_read(REG[0])==0xfffffc02 and get(result)==0xdeadbeef
    # Original fast receive leaves the final tail stale; head defines emptiness.
    assert get(blocks[0]+12)==messages[1]-24
   # Reuse an empty queue with a stale tail: the original send must replace it.
   fresh=RAM+0x1300;vm.mem_write(fresh-24,bytes(24)+b'C'*16)
   vm.reg_write(REG[0],dst);vm.reg_write(REG[1],fresh);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
   vm.emu_start(ENTRY|1,END,count=5000)
   assert vm.reg_read(REG[0])==0 and get(blocks[0]+8)==get(blocks[0]+12)==fresh-24
   assert get(fresh-24)==0 and len(blocks)==initial_allocs and not lock_stack
  finally:vm.hook_del(h)
 print('PASS native create/send/receive: FIFO returns original payload pointers; empty poll returns FFFFFC02 without changing output; stale tail is replaced on next send, no new queue allocation. No payload consumer, free or real synchronization executed.')

if __name__=='__main__':check()
