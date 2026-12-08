"""Native parameter lookup/length/data decoding and bounded read.
Synthetic backing records, original decoding/memcpy. Oversize stops at error
formatting; no assumption that the error handler returns. No real store/lock.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE

SPANS=((0xc83b4e,0xc83bb0,'709ec6a357488d56b905e58135b0aee5f91ebf50968df4d3514f896f045b2452'),
 (0xc842e4,0xc843ec,'260be77609e0baf7f3d888ff852f1b77b1dd2266c8dc0f7f84e4cf1ef01b1e39'))
ROOT=0x1b2e9d8
RAM,STACK,END=0x04100000,0x0410f000,0x04110000
BLOB,GROUPS,RECORDS,OUT=RAM+0x1000,RAM+0x2000,RAM+0x3000,RAM+0x4000
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(4)]


def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);pages=set()
 def mapping(lo,hi):
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
 for lo,hi,sha in SPANS:
  data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==sha
  mapping(lo,hi);vm.mem_write(lo,data)
 for lo,hi in ((0x6750c0,0x6757b4),(0x67e4e0,0x67e4e4)):
  mapping(lo,hi);vm.mem_write(lo,raw[lo-VA_BASE:hi-VA_BASE])
 mapping(RAM,END+4096);mapping(ROOT,ROOT+12)
 vm.mem_write(ROOT,struct.pack('<III',BLOB,GROUPS,RECORDS))
 vm.mem_write(BLOB+16,struct.pack('<I',2))
 vm.mem_write(GROUPS,struct.pack('<HIHI',1,0,1,1)) # two groups, one record each
 payload=bytes.fromhex('341278569abcdef0')
 seen=[]
 def code(m,pc,n,_):
  if pc==0x67e4e0:
   seen.append('oversize');m.emu_stop();return
  if pc==0x6750c0:seen.append(('copy',m.reg_read(REG[2])))
  assert any(lo<=pc and pc+n<=hi for lo,hi,_ in SPANS) or 0x6750c0<=pc<0x6757b4,hex(pc)
 vm.hook_add(UC_HOOK_CODE,code)
 def invoke(ident,capacity=8):
  seen.clear();vm.mem_write(OUT-4,b'\xa5'*20)
  for r,v in zip(REG,(ident,OUT,capacity,1)):vm.reg_write(r,v)
  vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
  vm.emu_start(0xc83b4f,END,count=2000)
  if 'oversize' not in seen:
   assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
  return vm.reg_read(REG[0]),bytes(vm.mem_read(OUT-4,20))
 for length in (0,2,8,12):
  for kind in ('inline-length','extended-0','extended-ff'):
   if kind=='inline-length' and length==0:continue # top-byte zero encodes extended length
   offset=0x100
   if kind=='inline-length':descriptor=(length<<24)|offset;prefix=b''
   elif kind=='extended-0':descriptor=offset;prefix=struct.pack('<HH',length,0x1234)
   else:descriptor=0xff000000|offset;prefix=struct.pack('<H',length)
   data=(payload*2)[:length];vm.mem_write(BLOB+offset,prefix+data)
   vm.mem_write(RECORDS+6,struct.pack('<HI',0x55,descriptor))
   rc,output=invoke(0x10000)
   if length>8:
    assert seen==['oversize'] and output==b'\xa5'*20
   else:
    assert rc==length and seen==[('copy',length)]
    assert output==b'\xa5'*4+data+b'\xa5'*(16-length)
 # Missing group, item, and tombstone are distinct lookup paths, same -1 result.
 for ident,tombstone in ((0x20000,False),(0x10001,False),(0x10000,True)):
  if tombstone:vm.mem_write(RECORDS+6,struct.pack('<HI',0,0xffffffff))
  rc,output=invoke(ident)
  assert rc==0xffffffff and output==b'\xa5'*20 and not seen
 print('PASS native parameter reader: direct/extended lengths 0/2/8 copied exactly, declared12 stops at oversize error boundary, missing group/item/tombstone returns -1 without touching output. Synthetic records only; backing store initialization and locks untested.')

if __name__=='__main__':check()
