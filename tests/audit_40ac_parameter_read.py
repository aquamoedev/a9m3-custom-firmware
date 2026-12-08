"""Original 40AC helper selects parameter IDs and copies two halfwords.
Parameter provider is an explicit stub with exact/short results; diagnostics
return in the fixture. The real provider lock and backing store do not execute.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE

SPANS=((0x4f8b70,0x4f8c26,'fb68da77bdc1e1848b57879f622d25f94c5c114fb955e64a614920be80ba6cf7'),
 (0x566c70,0x566ca2,'6c9b3c0ea48ce8e7876f994d0ab03ed82adafcdb1aea113927356b33e35704af'))
TABLES=((0x110e9c0,0x110e9d0,'1da610d49ee518d21c28d1645af0a4c3919761269b9762370ac56717ca894029'),
 (0x13bff00,0x13bffa0,'cbd4bfdc47030775419b04308271b386a9ae5d3ecc61e8a2c5cd6acf9bf95c0a'))
ENTRY,PROVIDER,LOG=0x4f8b70,0xc83c08,0xbdf3e2
RAM,STACK,END=0x04100000,0x0410f000,0x04110000
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(4)]


def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);pages=set()
 def mapping(lo,hi):
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
 for lo,hi,sha in (*SPANS,*TABLES):
  data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==sha
  mapping(lo,hi);vm.mem_write(lo,data)
 for lo,n in ((RAM,0x12000),(PROVIDER,4),(LOG,4)):mapping(lo,lo+n)
 ids=struct.unpack('<40I',raw[0x13bff00-VA_BASE:0x13bffa0-VA_BASE])
 count=0
 # Valid selector ranges; contradictory auxiliary=1/override!=0 is excluded.
 for index in range(4):
  for category in range(4):
   for auxiliary,override in ((0,0),(0,1),(0,2),(0,3),(1,0)):
    column=int(auxiliary==1 or override in (1,2))
    expected_id=ids[2*((1,4,3,0)[index]+5*category)+column]
    for returned in (8,2,0):
     for poison in (0x00,0xa5):
      destination=RAM+0x100;vm.mem_write(destination-4,b'\xcd'*12)
      vm.mem_write(STACK-4096,bytes([poison])*4096);vm.mem_write(STACK,struct.pack('<I',override))
      data=bytes.fromhex('341278569abcdef0');calls=[];logs=[]
      def code(m,pc,n,_):
       rd=m.reg_read;wr=m.reg_write
       if pc==PROVIDER:
        assert (rd(REG[0]),rd(REG[2]))==(expected_id,8)
        ptr=rd(REG[1]);assert STACK-256<ptr<STACK
        assert bytes(m.mem_read(ptr,8))==bytes([poison])*8
        m.mem_write(ptr,data[:returned]);calls.append(expected_id);wr(REG[0],returned)
       elif pc==LOG:
        assert returned!=8 and (rd(REG[2]),rd(REG[3]))==(expected_id,returned)
        assert struct.unpack('<I',m.mem_read(rd(a.UC_ARM_REG_SP),4))==(8,)
        logs.append(pc);wr(REG[0],0)
       elif any(lo<=pc and pc+n<=hi for lo,hi,_ in SPANS):return
       else:raise AssertionError(('unexamined helper code',hex(pc)))
       wr(a.UC_ARM_REG_PC,rd(a.UC_ARM_REG_LR))
      h=vm.hook_add(UC_HOOK_CODE,code)
      for r,v in zip(REG,(destination,index,category,auxiliary)):vm.reg_write(r,v)
      vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
      try:vm.emu_start(ENTRY|1,END,count=1000)
      finally:vm.hook_del(h)
      assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
      assert vm.reg_read(REG[0])==1 and calls==[expected_id] and len(logs)==int(returned!=8)
      expected=(data[:returned]+bytes([poison])*(8-returned))[:4]
      assert bytes(vm.mem_read(destination-4,12))==b'\xcd'*4+expected+b'\xcd'*4
      count+=1
 print(f'PASS {count} native parameter-helper probes: table/column selection, 8-byte read request and exact first-four-byte copies. Short reads only log; helper still returns 1 and copies residual stack bytes. Provider/backing store/diagnostic semantics not proven; not safe to treat return as valid settings.')

if __name__=='__main__':check()
