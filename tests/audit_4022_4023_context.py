"""Original context-dependent setters with explicitly seeded options, not live OS objects.
4023's external action is stopped before execution; no fake successful return.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from factory_still_batch_receive import SETTINGS

SPANS=((0x95ab72,0x95acc8,'5ef3d8a9abd63bac7e65cdb6894a986f7386e3591668361331a3f719af6af656'),
 (0x386ef4,0x386fb6,'d87611c0b6620831b72a9715e2285e4e56db25d7cfea536740fe67b45b88c814'),
 (0xbc8008,0xbc8012,'71806b9ca839f476cf10206049076ac4947d50a63e8b057b26316409291c1144'))
CONTEXT,OPTIONS=0x17dc468,0x04108000
RAM,STACK,END=0x04100000,0x0410f000,0x04110000


def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);pages=set()
 for lo,hi,sha in SPANS:
  data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==sha
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
  vm.mem_write(lo,data)
 for lo,n in ((RAM,0x12000),(SETTINGS&~4095,8192),(CONTEXT&~4095,4096),(0x1b03000,4096),(0xb2f000,4096),(0xbba000,4096)):vm.mem_map(lo,n)
 assert raw[0xb2f286-VA_BASE:0xb2f28a-VA_BASE]==bytes.fromhex('00207047')
 vm.mem_write(0xb2f286,bytes.fromhex('00207047'));vm.mem_write(CONTEXT+0x34,struct.pack('<I',OPTIONS))
 stores=[];boundary=[];seen=[]
 def code(m,pc,n,_):
  if pc==0xbba690:
   boundary.append(m.reg_read(a.UC_ARM_REG_R0));m.emu_stop();return
  if pc==0xbc8008:seen.append(pc)
  assert any(lo<=pc and pc+n<=hi for lo,hi,_ in SPANS) or 0xb2f286<=pc<0xb2f28a,hex(pc)
 def write(m,t,addr,n,value,u):
  if not STACK-4096<=addr<STACK:stores.append((addr,n,value))
 vm.hook_add(UC_HOOK_CODE,code);vm.hook_add(UC_HOOK_MEM_WRITE,write)
 def invoke(entry,packet,flag,initial):
  outputs=[]
  for ptr in (RAM+0x100,RAM+0x2100):
   vm.mem_write(SETTINGS,initial);vm.mem_write(OPTIONS+0x2df,bytes([flag]));vm.mem_write(ptr,packet)
   vm.mem_write(STACK-4096,b'\xa5'*4096);stores.clear();boundary.clear();seen.clear()
   vm.reg_write(a.UC_ARM_REG_R0,ptr);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
   vm.emu_start(entry|1,END,count=2000)
   assert bytes(vm.mem_read(ptr,len(packet)))==packet
   assert all(SETTINGS<=addr and addr+n<=SETTINGS+0xef4 for addr,n,_ in stores)
   if not boundary:assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
   outputs.append((bytes(vm.mem_read(SETTINGS,0xef4)),tuple(stores),tuple(boundary),tuple(seen)))
  assert outputs[0]==outputs[1]
  return outputs[0]
 packet=bytearray(32);packet[8]=3
 for off,value in ((10,11),(12,22),(14,33),(16,44),(18,55),(20,66),(28,77),(30,88)):struct.pack_into('<H',packet,off,value)
 packet[22:28]=bytes(range(1,7))
 for flag in (0,1):
  initial=bytearray(0xef4);initial[0x2de]=9;initial[0x8f7]=0xff
  first,_,outside,getters=invoke(0x95ab72,bytes(packet),flag,bytes(initial));assert not outside and getters==(0xbc8008,)
  assert first[0x2de]==0 and first[0x8f7]==0 # wrap byte counter
  for src,dst in ((10,0x7f8),(12,0x7fa),(14,0x818),(16,0x81a),(18,0x81e),(20,0x81c),(28,0x8c8),(30,0x8ca)):assert first[dst:dst+2]==packet[src:src+2]
  for src,dst in ((8,0x814),(22,0x8c4),(23,0x8d4),(24,0x820),(25,0x824),(26,0x828),(27,0x82c)):assert struct.unpack_from('<I',first,dst)==(packet[src],)
  initial=bytearray(first);initial[0x2de]=9
  same,_,_,_=invoke(0x95ab72,bytes(packet),flag,bytes(initial))
  assert same[0x8f7]==0 and same[0x2de]==(0 if flag else 9)
 for flag in (0,1):
  for value in (0,1,8):
   initial=bytearray(0xef4);initial[0x2de]=9;initial[0x8f7]=0xff
   packet=bytes(8)+bytes([value,0,7,0])
   result,writes,outside,getters=invoke(0x386ef4,packet,flag,bytes(initial))
   if value==1:
    assert outside==(0,) and not writes and not getters and result==initial
   else:
    assert not outside and getters==(0xbc8008,)
    assert struct.unpack_from('<I',result,0x7d4)==(value,) and result[0x86c]==7
    assert result[0x2de]==(9 if not flag and value==0 else 0)
 print('PASS 4022: changed/equal/context-flag paths, byte-counter wrap and field copies at two addresses. 4023 values 0/8 return; changed value 1 reaches external action(0) before context read or stores; no fake return.')

if __name__=='__main__':check()
