"""BA7526 through lock boundary / native six-field snapshot, not completion.
The diagnostic sink is stubbed. Lock acquisition is either stopped or explicitly
supplied; no native scheduler, unlock, comparison or later action executes.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from factory_still_batch_receive import SETTINGS

SPANS=((0xba7526,0xba7556,'700ce01a17aeb798ec5ff68bea4b22e77e4eded302c74181ac195300023af3cc'),
 (0x4c46c8,0x4c4778,'246df882f6c5d3bf70d73e947ed5df8ef5e226d89efe0e8db1ba04d1a96dc069'),
 (0xba7e60,0xba7ede,'69b03ad04d0ec0cbc12f33403b4d2e606bac52aaabcd3957d1d6a65d629490b3'))
STATE,SNAPSHOT,COMPARE,LOCK=0x17b8320,0x17b9258,0xba8008,0x63d648
RAM,STACK=0x04100000,0x0410f000
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(4)]

def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);pages=set()
 for lo,hi,digest in SPANS:
  data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==digest
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
  vm.mem_write(lo,data)
 for lo,n in ((RAM,65536),(SETTINGS&~4095,8192),(STATE&~4095,8192),(0x1aee000,4096),(0x1b03000,4096),(LOCK&~4095,4096),(COMPARE&~4095,4096),(0xbdd000,4096)):vm.mem_map(lo,n)
 cases=0
 # Explicit mode-class observations from the original jump table.
 for mode,want in ((0,7),(3,1),(8,4),(9,3),(20,12),(27,4)):
  for state in (0,1,2,3):
   for acquire in (False,True):
    for input_at in (SETTINGS,RAM+0x1000):
     settings=bytearray(0xef4)
     for off,value in ((0x148,mode),(0x124,7),(0x33c,1),(0xf4,0x1234),(0xf8,0x5678),(0x1d8,0x42)):struct.pack_into('<I',settings,off,value)
     settings[0x2c8]=2;vm.mem_write(input_at,bytes(settings))
     vm.mem_write(STATE,b'\xa5'*16);vm.mem_write(STATE+4,struct.pack('<I',state));vm.mem_write(SNAPSHOT,b'\xcd'*24)
     vm.mem_write(STACK-4096,b'\xa5'*4096);stores=[];events=[]
     def step(m,pc,n,_):
      r=m.reg_read;w=m.reg_write
      if pc==0xbddfc4:
       assert tuple(r(x) for x in REG)==(4,0x6002,mode,0);events.append('diagnostic');w(REG[0],0);w(a.UC_ARM_REG_PC,r(a.UC_ARM_REG_LR));return
      if pc==LOCK:
       assert r(REG[0])==0x13;events.append('lock')
       if not acquire:m.emu_stop();return
       w(REG[0],0);w(a.UC_ARM_REG_PC,r(a.UC_ARM_REG_LR));return
      if pc==COMPARE:events.append('compare');m.emu_stop();return
      assert any(lo<=pc and pc+n<=hi for lo,hi,_ in SPANS),hex(pc)
     def write(m,t,addr,n,value,u):
      if not STACK-4096<=addr<STACK:stores.append((addr,n,value))
     hooks=[vm.hook_add(UC_HOOK_CODE,step),vm.hook_add(UC_HOOK_MEM_WRITE,write)]
     vm.reg_write(REG[0],input_at);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,RAM+0xff00|1)
     try:vm.emu_start(0xba7527,0,count=1000)
     finally:
      for h in hooks:vm.hook_del(h)
     expected_state=2 if state in (1,2) else state
     assert struct.unpack('<I',vm.mem_read(STATE+4,4))==(expected_state,)
     first=[(STATE+4,4,2)] if state in (1,2) else []
     if acquire:
      assert vm.reg_read(a.UC_ARM_REG_PC)==COMPARE and events==['diagnostic','lock','compare']
      expect=struct.pack('<4I',mode,0x1234,0x5678,0x42)+bytes([2,0xcd,0xcd,0xcd])+struct.pack('<I',want)
      assert bytes(vm.mem_read(SNAPSHOT,24))==expect
      assert stores==first+[(SNAPSHOT,4,mode),(SNAPSHOT+4,4,0x1234),(SNAPSHOT+8,4,0x5678),(SNAPSHOT+16,1,2),(SNAPSHOT+12,4,0x42),(SNAPSHOT+20,4,want)]
     else:
      assert vm.reg_read(a.UC_ARM_REG_PC)==LOCK and events==['diagnostic','lock']
      assert bytes(vm.mem_read(SNAPSHOT,24))==b'\xcd'*24 and stores==first
     assert bytes(vm.mem_read(input_at,0xef4))==settings;cases+=1
 print(f'PASS {cases} shared-action probes: pre-lock state normalization, no early snapshot writes, six native field copies only after supplied lock; classification values and untouched padding checked. Comparison/unlock/async continuation not executed.')

if __name__=='__main__':check()
