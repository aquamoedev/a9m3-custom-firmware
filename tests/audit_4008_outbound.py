"""Factory 4008 outbound message construction; allocation/send boundaries stubbed.
Queues, remote effects, failure/wait policy are not proven. Inputs move between
addresses; actual wrappers, source setter and destructors execute.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from factory_still_batch_receive import SETTINGS

SPANS=((0x385874,0x3858ba,'ea0613ca9ebdf521ef23f700d2c824977d8a4d1462bd13249a6fd446b14eee49'),
 (0x95bba4,0x95bbdc,'b2d234877a02df524ab019f75ea20c1b74a16633bb54edcd4bc26ed4f4bde6f9'),
 (0xb7af48,0xb7af92,'d9851b37f73600a3a0a38be726de9c8082008b363e4e10274eae09629325fa52'),
 (0xb7afa0,0xb7afea,'fb7dc3d64c3380f56e7a06c02789130a80df776e932aa408bdc7e95c3e8591b9'),
 (0xb7b2dc,0xb7b324,'bcbf236a15f73c470f8c58d5724c0feb010f32c58bd5779963e9c0b2272f3ef7'),
 (0x68eb76,0x68ebe4,'9c1ab1761c896a8422fd38d78941c3dbfec1f0597441712be0a82e7bdb7882f9'),
 (0xc86a42,0xc86a48,'31b09f60674e9bd0bc4a9b40761a692cc1bebd5a9b642cc52526f7e3bdf7967d'))
ALLOC,SEND,FREE=0x56906c,0x5bacd0,0x5bb498
RAM,STACK,END=0x04100000,0x0410f000,0x04110000
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(13)]

def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);pages=set()
 for lo,hi,digest in SPANS:
  data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==digest
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
  vm.mem_write(lo,data)
 for pc in (ALLOC,SEND,FREE):
  page=pc&~4095
  if page not in pages:vm.mem_map(page,4096);pages.add(page)
 for lo,n in ((RAM,0x12000),(SETTINGS&~4095,8192),(0x1b03000,4096)):vm.mem_map(lo,n)
 events=[];sent=[];allocations={}
 def trace(m,pc,n,_):
  r=m.reg_read;w=m.reg_write
  if pc==ALLOC:
   assert r(REG[0])==0x90040193
   size=r(REG[2]);assert size in (12,16)
   ptr=RAM+0x8000+0x100*len(allocations);allocations[ptr]=size
   m.mem_write(ptr-12,bytes(size+12));m.mem_write(r(REG[1]),struct.pack('<I',ptr));events.append(('alloc',size));w(REG[0],0)
  elif pc==SEND:
   ptr=r(REG[1]);assert r(REG[0])==0x90040193 and ptr in allocations
   assert struct.unpack('<I',m.mem_read(ptr-12,4))==(0x90030001,)
   sent.append(bytes(m.mem_read(ptr,allocations[ptr])));events.append(('send',allocations[ptr]));w(REG[0],0)
  elif pc==FREE:raise AssertionError('successful outgoing buffer unexpectedly freed')
  elif any(lo<=pc and pc+n<=hi for lo,hi,_ in SPANS):return
  else:raise AssertionError(('unexamined path',hex(pc)))
  w(a.UC_ARM_REG_PC,r(a.UC_ARM_REG_LR))
 vm.hook_add(UC_HOOK_CODE,trace)
 for mode,kind,value in ((0,0,0),(1,9,0x12345678),(1,8,7),(25,9,99)):
  observations=[]
  for ptr in (RAM+0x100,RAM+0x2100):
   events.clear();sent.clear();allocations.clear();vm.mem_write(SETTINGS,bytes(0xef4));vm.mem_write(STACK-4096,b'\xa5'*4096)
   vm.mem_write(SETTINGS+0x148,struct.pack('<I',mode));packet=struct.pack('<BBHI',5,0,0x4008,0)+bytes([kind,3,0,0])+struct.pack('<I',value);vm.mem_write(ptr,packet)
   vm.reg_write(REG[0],ptr);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
   vm.emu_start(0x385875,END,count=2000)
   assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
   selected=0 if mode==25 else value if mode==1 and kind==9 else 1
   assert sent==[struct.pack('<BBHII',5,0,0xd003,0,selected),struct.pack('<BBHIII',5,0,0xd006,0,0x4000000,int(mode==25))]
   assert events==[('alloc',12),('send',12),('alloc',16),('send',16)]
   assert bytes(vm.mem_read(ptr,16))==packet
   assert struct.unpack('<III',vm.mem_read(SETTINGS+0x124,12))==(value,kind,3)
   observations.append((tuple(sent),bytes(vm.mem_read(SETTINGS,0xef4))))
  assert observations[0]==observations[1]
 print('PASS 4008: four mode branches at two input addresses emit D003 then D006 with scalar payloads, correct source, no successful-path free; local fields match. Allocator/transport/remote effects remain stubs.')

if __name__=='__main__':check()
