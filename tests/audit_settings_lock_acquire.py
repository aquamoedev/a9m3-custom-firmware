"""Execute original lock acquisition for explicitly seeded single-core objects.
No scheduler, priority adjustment, competing CPU or unlock is emulated. Stop
before WFE/queueing rather than invent a successful contested acquisition.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from audit_settings_lock_refusal import CORE_TABLE,MAX_ID,CORE,END
from audit_shared_settings_action import SPANS,STATE,SNAPSHOT,COMPARE,LOCK,RAM,STACK,REG

LOCK_END=0x63d99c
LOCK_TABLE,SPIN=0x1be0614,0x1c3cc0c
THREAD,ATTR,OTHER,PREVIOUS=RAM+0x8100,RAM+0x8200,RAM+0x8300,RAM+0x8400
NODE=LOCK_TABLE+18*20 # id 19


def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 assert hashlib.sha256(raw[LOCK-VA_BASE:LOCK_END-VA_BASE]).hexdigest()=='b17c0f800abe3f2f3d1b01ea1516340fb10484052cfad7a1b7373c4577219a47'
 vm=Uc(UC_ARCH_ARM,UC_MODE_ARM);vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A15);pages=set()
 def mapping(lo,hi):
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
 for lo,hi in ((LOCK,LOCK_END),*((lo,hi) for lo,hi,_ in SPANS)):
  mapping(lo,hi);vm.mem_write(lo,raw[lo-VA_BASE:hi-VA_BASE])
 for lo,n in ((RAM,65536),(CORE_TABLE,16),(MAX_ID,4),(NODE,20),(SPIN,4),(STATE,16),(SNAPSHOT,24),(0x1aeeeac,24),(0x1b03000,4096),(COMPARE,4),(0xbddfc4,4)):
  mapping(lo,lo+n)
 def word(addr,value):vm.mem_write(addr,struct.pack('<I',value))
 def get(addr):return struct.unpack('<I',vm.mem_read(addr,4))[0]
 stores=[];stops=[]
 def trace(m,pc,n,_):
  if pc in (0x63d728,0x63d760,0x63d7ec):
   stops.append(pc);m.emu_stop();return
  if pc==0xbddfc4:
   m.reg_write(REG[0],0);m.reg_write(a.UC_ARM_REG_PC,m.reg_read(a.UC_ARM_REG_LR));return
  if pc==COMPARE:stops.append(pc);m.emu_stop();return
  assert LOCK<=pc and pc+n<=LOCK_END or any(lo<=pc and pc+n<=hi for lo,hi,_ in SPANS),('unexpected lock/caller path',hex(pc))
 def write(m,t,addr,n,value,u):
  if not STACK-4096<=addr<STACK:stores.append((addr,n,value))
 vm.hook_add(UC_HOOK_CODE,trace);vm.hook_add(UC_HOOK_MEM_WRITE,write)
 def seed(owner=0,spin=0,attributes=0,current=True):
  vm.mem_write(CORE,bytes(0x500));vm.mem_write(CORE_TABLE,struct.pack('<4I',*([CORE]*4)))
  word(MAX_ID,19);word(CORE,THREAD);word(CORE+4,THREAD);word(CORE+12,int(current))
  word(THREAD+0x54,PREVIOUS);vm.mem_write(THREAD+13,bytes([5,5]))
  vm.mem_write(NODE,bytes(20));word(NODE+8,ATTR);word(NODE+12,owner)
  word(ATTR,attributes);word(ATTR+4,6);word(SPIN,spin)
  vm.reg_write(a.UC_ARM_REG_CPSR,0x13);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END)
  vm.reg_write(REG[0],19);stores.clear();stops.clear()
 seed();vm.emu_start(LOCK,END,count=1000)
 assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(REG[0])==0 and vm.reg_read(a.UC_ARM_REG_SP)==STACK
 assert get(NODE+12)==THREAD and get(NODE+16)==PREVIOUS and get(THREAD+0x54)==NODE and get(SPIN)==0
 assert stores==[(SPIN,4,1),(NODE+12,4,THREAD),(NODE+16,4,PREVIOUS),(THREAD+0x54,4,NODE),(SPIN,4,0)]
 assert vm.reg_read(a.UC_ARM_REG_CPSR)&0x80==0
 # A second acquisition by the same thread is rejected, not recursive success.
 stores.clear();vm.reg_write(REG[0],19);vm.reg_write(a.UC_ARM_REG_LR,END);vm.emu_start(LOCK,END,count=1000)
 assert vm.reg_read(REG[0])==0xffffffd7 and get(NODE+12)==THREAD and get(THREAD+0x54)==NODE
 assert stores==[(SPIN,4,1),(SPIN,4,0)]
 for kwargs,error in (({'current':False},0xffffffe7),({'attributes':3},0xffffffe4)):
  seed(**kwargs);vm.emu_start(LOCK,END,count=1000)
  assert not stops and vm.reg_read(REG[0])==error and get(NODE+12)==0 and get(THREAD+0x54)==PREVIOUS and get(SPIN)==0
 seed(spin=1);vm.emu_start(LOCK,END,count=1000)
 assert stops==[0x63d728] and not stores and get(NODE+12)==0
 seed(owner=OTHER);vm.emu_start(LOCK,END,count=1000)
 assert stops==[0x63d7ec] and stores==[(SPIN,4,1)] and get(NODE+12)==OTHER
 # Actual shared caller: lock success produced by original instructions rather
 # than a supplied return, then stop before downstream comparison/action.
 seed();settings=RAM+0x1000;b=bytearray(0xef4)
 for off,value in ((0x148,3),(0xf4,0x1234),(0xf8,0x5678),(0x1d8,0x42)):struct.pack_into('<I',b,off,value)
 b[0x2c8]=2;vm.mem_write(settings,bytes(b));vm.mem_write(STATE,bytes(16));vm.mem_write(SNAPSHOT,b'\xcd'*24)
 vm.reg_write(REG[0],settings);vm.reg_write(a.UC_ARM_REG_LR,END|1);stores.clear();vm.emu_start(0xba7527,END,count=2000)
 assert stops==[COMPARE] and get(NODE+12)==THREAD and get(THREAD+0x54)==NODE and get(SPIN)==0
 assert bytes(vm.mem_read(SNAPSHOT,24))==struct.pack('<4I',3,0x1234,0x5678,0x42)+bytes([2,0xcd,0xcd,0xcd])+struct.pack('<I',1)
 print('PASS native uncontended lock: owner/held-list linked, spin released and IRQ restored; repeat owner -41, ceiling -28, no-current -25. Contention stopped before wait/queue; shared caller reaches snapshot with actual acquisition, not an injected success. Unlock remains untested.')

if __name__=='__main__':check()
