"""40A2 original updates through its final external-action boundary.
Context objects are explicit fixtures; diagnostics are stubs. Never execute or
fake-return from BA7526, and never claim the enclosing handler has returned.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from factory_still_batch_receive import SETTINGS
from audit_batch_pre_callbacks import HELPERS,CONTEXT

ENTRY,BOUNDARY=0x3895e0,0xba7526
SPANS=((ENTRY,0x389682,'aa42ff31661bb8bef486bd8ba4a952cb5ba1f7db5bf6e2efea06d3ec18ca73e1'),
 (0x95aa54,0x95aaea,'2668bad2666ec53606d5b444cf1c5274704a2d9995e81fee2082dca647c0c6c7'),HELPERS[0])
RAM,STACK,END=0x04100000,0x0410f000,0x04110000
OPTIONS=RAM+0x8000
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(4)]


def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);pages=set()
 for lo,hi,digest in SPANS:
  data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==digest
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
  vm.mem_write(lo,data)
 for lo,n in ((RAM,0x12000),(SETTINGS&~4095,8192),(CONTEXT&~4095,4096),(0x1b03000,4096),(BOUNDARY&~4095,4096),(0xbdd000,4096),(0xbdf000,4096)):vm.mem_map(lo,n)
 vm.mem_write(CONTEXT+12,struct.pack('<I',OPTIONS))
 stores=[];logs=[];boundary=[];getters=[]
 def code(m,pc,n,_):
  rd=m.reg_read
  if pc==BOUNDARY:
   assert rd(REG[0])==SETTINGS
   boundary.append(pc);m.emu_stop();return
  if pc==0xbddfc4:
   logs.append(tuple(rd(r) for r in REG));m.reg_write(REG[0],0);m.reg_write(a.UC_ARM_REG_PC,rd(a.UC_ARM_REG_LR));return
  if pc==0xbc8008:getters.append(pc)
  assert any(lo<=pc and pc+n<=hi for lo,hi,_ in SPANS),hex(pc)
 def write(m,t,addr,n,value,u):
  if not STACK-4096<=addr<STACK:stores.append((addr,n,value))
 vm.hook_add(UC_HOOK_CODE,code);vm.hook_add(UC_HOOK_MEM_WRITE,write)
 cases=0
 for mode in (0,31,32):
  for flag in (0,1):
   for value in (0,1,2):
    for auxiliary in (0,1):
     results=[]
     for ptr in (RAM+0x100,RAM+0x2100):
      initial=bytearray(0xef4)
      for off,v in ((0x148,mode),(0x2c4,auxiliary),(0x220,1),(0x224,1),(0x22c,1),(0x228,2),(0x230,1),(0x234,1)):struct.pack_into('<I',initial,off,v)
      vm.mem_write(SETTINGS,bytes(initial));vm.mem_write(OPTIONS+0xdd4,struct.pack('<I',flag))
      packet=struct.pack('<BBHI',5,0,0x40a2,0)+bytes([value,0,0,0]);vm.mem_write(ptr,packet)
      stores.clear();logs.clear();boundary.clear();getters.clear()
      vm.reg_write(REG[0],ptr);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
      vm.emu_start(ENTRY|1,END,count=2000)
      assert boundary==[BOUNDARY] and vm.reg_read(a.UC_ARM_REG_PC)==BOUNDARY
      effective=0 if flag else value
      category=2 if mode==32 or (mode==31 and flag) else 1 if mode==31 or effective==2 or (effective==1 and auxiliary==1) else 0
      expected=bytearray(initial);struct.pack_into('<I',expected,0x2c0,effective);expected[0x2c8]=category
      for off,v in zip((0x250,0x254,0x258),(0,0,0) if category==2 else (1,3,1)):struct.pack_into('<I',expected,off,v)
      expected[0x23c]=0 if category==2 else 1
      got=bytes(vm.mem_read(SETTINGS,0xef4));assert got==expected,(mode,flag,value,auxiliary)
      assert logs==[(4,0x2034,effective,255)] and len(getters)==(2 if mode==31 else 1)
      assert len(stores)==6 and all(SETTINGS<=addr and addr+n<=SETTINGS+0xef4 for addr,n,_ in stores)
      assert bytes(vm.mem_read(ptr,len(packet)))==packet
      results.append((got,tuple(stores),tuple(logs),tuple(boundary)))
     assert results[0]==results[1];cases+=1
 print(f'PASS 40A2: {cases} mode/context/value cases at two addresses; exact local stores and scalar diagnostic match; all stop at BA7526(global settings), never claim dispatch completion.')

if __name__=='__main__':check()
