"""Read archived CN2 BK4 data using native binding/provider/helper code.
The archived update blob is not a measurement of current camera RAM. Group
semaphore acquisition/release are explicit stubs; no firmware writes occur.
"""
from pathlib import Path
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from audit_parameter_record_reader import SPANS as READER_SPANS,ROOT
from audit_40ac_parameter_read import SPANS as HELPER_SPANS,TABLES

BLOB_PATH=Path(__file__).resolve().parents[2]/'unpacked/a9m3_fw/firmware.tar_unpacked/0110_backup/SYSIPSX-DSLR/OS/CX89601_CN2.bin'
BLOB_SHA='3f34a20e950b5b13bf4de82861437bb7651490b279db90e07bfded127e5ce562'
BLOB,WORK,STACK,END=0x04000000,0x04800000,0x0480f000,0x04810000
GROUP_LOCKS=0x147bbd4
EXTRA=((0x5b4060,0x5b40d8,'73fb2c6d535c19cf543911839f83b8a718e781629af175ffd3a4624a91a2a130'),
 (0xc83c08,0xc83c48,'f175c365b943fe3cf7f89d201430e3ed701671bcfae7626df43998c66f642d56'))
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(4)]

def decode(blob,ident):
 groups=struct.unpack_from('<I',blob,16)[0];g,i=ident>>16,ident&65535
 assert g<groups
 count,first=struct.unpack_from('<HI',blob,256+6*g);assert i<count
 _,descriptor=struct.unpack_from('<HI',blob,256+groups*6+(first+i)*6);assert descriptor!=0xffffffff
 tag,offset=descriptor>>24,descriptor&0xffffff
 length=tag if tag not in (0,255) else struct.unpack_from('<H',blob,offset)[0]
 start=offset+(4 if tag==0 else 2 if tag==255 else 0)
 assert start+length<=len(blob)
 return blob[start:start+length]

def check(blob_path=BLOB_PATH,blob_sha=BLOB_SHA,*,extra_spans=(),probe=None):
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 blob=blob_path.read_bytes();assert hashlib.sha256(blob).hexdigest()==blob_sha and blob[12:15]==b'BK4'
 ids=struct.unpack_from('<40I',raw,0x13bff00-VA_BASE);values={i:decode(blob,i) for i in ids}
 assert len(values)==40 and all(len(v)==8 for v in values.values())
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);pages=set()
 def mapping(lo,hi):
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
 spans=(*READER_SPANS,*HELPER_SPANS,*EXTRA,*extra_spans)
 for lo,hi,sha in (*spans,*TABLES):
  data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==sha
  mapping(lo,hi);vm.mem_write(lo,data)
 mapping(0x6750c0,0x6757b4);vm.mem_write(0x6750c0,raw[0x6750c0-VA_BASE:0x6757b4-VA_BASE])
 for lo,hi in ((BLOB,BLOB+len(blob)),(WORK,END+4096),(ROOT,ROOT+12),(GROUP_LOCKS,GROUP_LOCKS+24),(0x64b8f8,0x64b8fc),(0x64bc40,0x64bc44)):mapping(lo,hi)
 vm.mem_write(BLOB,blob);vm.mem_protect(BLOB,(len(blob)+4095)&~4095,1)
 vm.mem_write(GROUP_LOCKS+20,struct.pack('<I',0x1234))
 events=[];providers=[]
 def code(m,pc,n,_):
  rd=m.reg_read;wr=m.reg_write
  if pc in (0x64b8f8,0x64bc40):
   assert rd(REG[0])==0x1234;events.append('lock' if pc==0x64b8f8 else 'unlock')
   wr(REG[0],0);wr(a.UC_ARM_REG_PC,rd(a.UC_ARM_REG_LR));return
  if pc==0xc83c08:providers.append(rd(REG[0]))
  assert any(lo<=pc and pc+n<=hi for lo,hi,_ in spans) or 0x6750c0<=pc<0x6757b4,hex(pc)
 vm.hook_add(UC_HOOK_CODE,code)
 def call(pc,*args):
  for r,v in zip(REG,args):vm.reg_write(r,v)
  vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
  vm.emu_start(pc|1,END,count=4000)
  assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
  return vm.reg_read(REG[0])
 assert call(0x5b4060,BLOB)==0
 for ident,data in values.items():
  events.clear();providers.clear();vm.mem_write(WORK,b'\xa5'*16)
  assert call(0xc83c08,ident,WORK+4,8)==8
  assert bytes(vm.mem_read(WORK,16))==b'\xa5'*4+data+b'\xa5'*4
  assert events==['lock','unlock'] and providers==[ident]
 count=0
 for index in range(4):
  for category in range(4):
   for auxiliary,override in ((0,0),(0,1),(0,2),(0,3),(1,0)):
    ident=ids[2*((1,4,3,0)[index]+5*category)+int(auxiliary==1 or override in (1,2))]
    vm.mem_write(STACK-4096,b'\xa5'*4096);vm.mem_write(STACK,struct.pack('<I',override));vm.mem_write(WORK,b'\xcd'*12)
    events.clear();providers.clear()
    assert call(0x4f8b70,WORK+4,index,category,auxiliary)==1
    assert bytes(vm.mem_read(WORK,12))==b'\xcd'*4+values[ident][:4]+b'\xcd'*4
    assert events==['lock','unlock'] and providers==[ident];count+=1
 print(f'PASS archived {blob_path.name} BK4: all 40 referenced IDs exist with length8; native binder/provider matches independent parser, {count} helper choices produce exact archived halfwords with A5 stack. Semaphore is stubbed; runtime loading/current values and pixels remain unobserved.')

 if probe:probe(vm,call,mapping,ids,values,events,providers)

if __name__=='__main__':check()
