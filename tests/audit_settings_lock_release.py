"""Native no-waiter lock release and LIFO ownership checks.
Explicit single-core objects; scheduler entry is stopped, not stubbed. A zero
reschedule field permits full return; no kernel task switch or waiter handoff.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from audit_settings_lock_acquire import LOCK,LOCK_END,LOCK_TABLE,SPIN,THREAD,ATTR,OTHER,PREVIOUS,NODE
from audit_settings_lock_refusal import CORE_TABLE,MAX_ID,CORE,END
from audit_shared_settings_action import RAM,STACK,REG

UNLOCK=0x63e0d0
SPANS=((UNLOCK,0x63e2c8,'ef287890251321d9b8d7103519707d5392f3b6282f46be2d98428ae23970d8e7'),
 (0x63d274,0x63d420,'777a274753cef82ac40a9792d5235f80fe77cd5844a868a0c028ecd6eccdbd04'),
 (0x63d478,0x63d598,'040471fa655eebb3dea37cdc3a496c2ae9f895033ae946ebb73764e4ce24ae38'),
 (0x63d5e4,0x63d614,'9fc3380861f80b1cc73fab258fbeaeb203727738b093a012de726301427b7e7c'),
 (LOCK,LOCK_END,'b17c0f800abe3f2f3d1b01ea1516340fb10484052cfad7a1b7373c4577219a47'))

def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 vm=Uc(UC_ARCH_ARM,UC_MODE_ARM);vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A15);pages=set()
 def mapping(lo,hi):
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
 for lo,hi,sha in SPANS:
  data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==sha
  mapping(lo,hi);vm.mem_write(lo,data)
 for lo,n in ((RAM,65536),(CORE_TABLE,16),(MAX_ID,4),(NODE-20,40),(SPIN,4),(0x64bfcc,4)):mapping(lo,lo+n)
 def word(addr,v):vm.mem_write(addr,struct.pack('<I',v))
 def get(addr):return struct.unpack('<I',vm.mem_read(addr,4))[0]
 stops=[]
 def trace(m,pc,n,_):
  if pc==0x64bfcc:stops.append(pc);m.emu_stop();return
  assert any(lo<=pc and pc+n<=hi for lo,hi,_ in SPANS),hex(pc)
 vm.hook_add(UC_HOOK_CODE,trace)
 def seed():
  vm.mem_write(CORE,bytes(0x500));vm.mem_write(CORE_TABLE,struct.pack('<4I',*([CORE]*4)))
  word(MAX_ID,19);word(CORE,THREAD);word(CORE+4,THREAD);word(CORE+12,1)
  word(SPIN,0);word(THREAD+0x54,PREVIOUS);word(ATTR,0)
  for node in (NODE-20,NODE):
   vm.mem_write(node,bytes(20));word(node,node);word(node+4,node);word(node+8,ATTR)
 def invoke(pc,num):
  stops.clear();vm.reg_write(a.UC_ARM_REG_CPSR,0x13);vm.reg_write(a.UC_ARM_REG_SP,STACK)
  vm.reg_write(a.UC_ARM_REG_LR,END);vm.reg_write(REG[0],num)
  vm.emu_start(pc,END,count=2000)
  if not stops:
   assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
   assert vm.reg_read(a.UC_ARM_REG_CPSR)&0x80==0
  return vm.reg_read(REG[0])
 # Two real acquisitions, reject releasing a non-head lock, then reverse order.
 seed();assert invoke(LOCK,19)==0 and invoke(LOCK,18)==0
 before=bytes(vm.mem_read(NODE-20,40));assert invoke(UNLOCK,19)==0xffffffd7
 assert bytes(vm.mem_read(NODE-20,40))==before and get(THREAD+0x54)==NODE-20 and get(SPIN)==0
 word(CORE+12,0) # explicit no-reschedule input, not a skipped scheduler
 assert invoke(UNLOCK,18)==0 and get(THREAD+0x54)==NODE and get(NODE-8)==0
 assert invoke(UNLOCK,19)==0 and get(THREAD+0x54)==PREVIOUS and get(NODE+12)==0 and get(SPIN)==0
 assert invoke(UNLOCK,19)==0xffffffd7
 # A different thread cannot release this held lock.
 seed();assert invoke(LOCK,19)==0;word(CORE,OTHER);word(CORE+4,OTHER)
 before=bytes(vm.mem_read(NODE,20));assert invoke(UNLOCK,19)==0xffffffd7
 assert bytes(vm.mem_read(NODE,20))==before and get(THREAD+0x54)==NODE and get(SPIN)==0
 # With rescheduling enabled, release still unlinks first, then enters scheduler.
 seed();assert invoke(LOCK,19)==0;invoke(UNLOCK,19)
 assert stops==[0x64bfcc] and get(NODE+12)==0 and get(THREAD+0x54)==PREVIOUS and get(SPIN)==0
 print('PASS native release: two acquired locks require LIFO release, wrong-thread/repeated release rejected (-41), held list restored and owners cleared. Reschedule=1 reaches scheduler only after unlink/spin release; no task switch or waiter handoff executed.')

if __name__=='__main__':check()
