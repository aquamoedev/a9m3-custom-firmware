"""Native lock admission errors and the shared caller's unchecked continuation.
Per-core scheduler pointer and max lock ID are explicit fixtures. No successful
acquire, scheduler, unlock, comparison or later action executes.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from factory_still_batch_receive import SETTINGS
from audit_shared_settings_action import SPANS,STATE,SNAPSHOT,COMPARE,LOCK,RAM,STACK,REG

ADMISSION=(0x63d648,0x63d6b0,'979c283dbe5db28ce81b2a3a2ff239b6ef949530af44047ec99e931f1215f49b')
RETURN=(0x63d994,0x63d9a0,'b1560df37673b88248abf65d6e5acb7f25a05ce64bcca6eebf08f303f7a90c3f')
CORE_TABLE,MAX_ID,CORE=0x1be76ec,0x114eaf4,RAM+0x8000
END=RAM+0xff00


def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 vm=Uc(UC_ARCH_ARM,UC_MODE_ARM);vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A15)
 pages=set()
 def mapping(lo,hi):
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
 for lo,hi,sha in (*SPANS,ADMISSION,RETURN):
  data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==sha
  mapping(lo,hi);vm.mem_write(lo,data)
 for lo,n in ((RAM,65536),(SETTINGS,0xef4),(STATE,16),(SNAPSHOT,24),(0x1aeeeac,24),(0x1b03000,4096),(COMPARE,4),(0xbddfc4,4),(CORE_TABLE,16),(MAX_ID,4)):
  mapping(lo,lo+n)
 vm.mem_write(CORE_TABLE,struct.pack('<4I',*([CORE]*4)));vm.mem_write(MAX_ID,struct.pack('<I',19))
 events=[];errors=[]
 def trace(m,pc,n,_):
  r=m.reg_read;w=m.reg_write
  if pc==0x63d6b0:events.append('admitted');m.emu_stop();return
  if pc==0x63d994:errors.append(r(REG[0]));return
  if pc==0xbddfc4:events.append('diagnostic');w(REG[0],0);w(a.UC_ARM_REG_PC,r(a.UC_ARM_REG_LR));return
  if pc==COMPARE:events.append('compare');m.emu_stop();return
  assert any(lo<=pc and pc+n<=hi for lo,hi,_ in (*SPANS,ADMISSION,RETURN)),hex(pc)
 vm.hook_add(UC_HOOK_CODE,trace)
 cases=((19,1,0x13,0xffffffe7),(19,0,0x93,0xffffffe7),
        (0,0,0x13,0xffffffee),(20,0,0x13,0xffffffee),(0xffffffff,0,0x13,0xffffffee),
        (19,0,0x13,None))
 for lock_id,context_flag,cpsr,error in cases:
  vm.mem_write(CORE,bytes(0x80));vm.mem_write(CORE+0x40,struct.pack('<I',context_flag))
  events.clear();errors.clear();vm.reg_write(a.UC_ARM_REG_CPSR,cpsr)
  vm.reg_write(REG[0],lock_id);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END)
  vm.emu_start(LOCK,END,count=200)
  if error is None:
   assert events==['admitted'] and not errors and vm.reg_read(a.UC_ARM_REG_PC)==0x63d6b0
  else:
   assert not events and errors==[error] and vm.reg_read(REG[0])==error
   assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
   assert vm.reg_read(a.UC_ARM_REG_CPSR)&0x80==cpsr&0x80
 # Run the actual caller with rejected acquisition. There is no injected lock
 # return: original ARM code produces each error, then Thumb caller continues.
 for context_flag,cpsr,maximum,error in ((1,0x13,19,0xffffffe7),(0,0x93,19,0xffffffe7),(0,0x13,18,0xffffffee)):
  vm.mem_write(MAX_ID,struct.pack('<I',maximum));vm.mem_write(CORE+0x40,struct.pack('<I',context_flag))
  settings=bytearray(0xef4)
  for off,value in ((0x148,3),(0xf4,0x1234),(0xf8,0x5678),(0x1d8,0x42)):struct.pack_into('<I',settings,off,value)
  settings[0x2c8]=2;vm.mem_write(SETTINGS,bytes(settings));vm.mem_write(STATE,bytes(16));vm.mem_write(SNAPSHOT,b'\xcd'*24)
  vm.mem_write(STACK-4096,b'\xa5'*4096);events.clear();errors.clear()
  vm.reg_write(a.UC_ARM_REG_CPSR,cpsr);vm.reg_write(REG[0],SETTINGS)
  vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
  vm.emu_start(0xba7527,END,count=1000)
  assert events==['diagnostic','compare'] and errors==[error]
  assert bytes(vm.mem_read(SNAPSHOT,24))==struct.pack('<4I',3,0x1234,0x5678,0x42)+bytes([2,0xcd,0xcd,0xcd])+struct.pack('<I',1)
  assert vm.reg_read(a.UC_ARM_REG_PC)==COMPARE
 print('PASS native lock admission: context/IRQ rejected (-25), invalid IDs rejected (-18), valid ID reaches acquisition body. Three actual rejection cases still lead caller to write snapshot and enter comparison; not lock success or a camera concurrency claim.')

if __name__=='__main__':check()
