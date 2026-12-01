"""Native BA8008 compares derived classifications and one stored scalar.
All helper code executes for selected modes, without logger/OS stubs. Globals
are fixture inputs, not observed camera state. No subsequent action executes.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE

SPANS=((0xba8008,0xba805c,'4160655c96c6fd10515aab7ae6a457bec906e3ddae8e7f57fa1eb8f749145a53'),
 (0xba8eca,0xba8f00,'7646ce7a2cb61d984aa680ed794af1731f92a9e58523101d0f1ed3e678d42b9c'),
 (0x4c6bc0,0x4c6cee,'ba67fabbdcae044460345a2c92ca2c40903405c7eba87020bf21398f136e1894'),
 (0xbb431e,0xbb4346,'80c31999be360a05a0b6fa360580e8f28fc9fff71367dc8f9e9decb5f32ccb42'),
 (0xba1c5c,0xba1c68,'d9cc1d9739b4f7a7c43de60e1c7b458586b7861bc61173ad4573917838f192ca'))
TABLE=(0xd85a50,0xd85ad8,'f9110e0e3f42cdd59eddde6e5ebf5bf5a76289b87ef590a44e326a952a4ca012')
SNAP,OLD,CACHE=0x17b9258,0x17b9270,0x1aeeeac
RAM,STACK,END=0x04100000,0x0410f000,0x04110000
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(4)]

def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);pages=set()
 def mapping(lo,hi):
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
 for lo,hi,sha in (*SPANS,TABLE):
  data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==sha
  mapping(lo,hi);vm.mem_write(lo,data)
 for lo,n in ((RAM,0x12000),(SNAP,48),(CACHE,32),(0x1b03000,4096),(0x1b02d00,4096),(0x1b7441c,4096),(0x1bd441c,4)):mapping(lo,lo+n)
 calls=[];stores=[]
 def code(m,pc,n,_):
  assert any(lo<=pc and pc+n<=hi for lo,hi,_ in SPANS),hex(pc)
  if pc in (0xba8eca,0x4c6bc0):
   calls.append((pc,tuple(m.reg_read(r) for r in REG[:3])))
 def write(m,t,addr,n,value,u):
  if not STACK-4096<=addr<STACK:stores.append((addr,n,value))
 vm.hook_add(UC_HOOK_CODE,code);vm.hook_add(UC_HOOK_MEM_WRITE,write)
 def word(addr,value):vm.mem_write(addr,struct.pack('<I',value))
 def invoke(want,stages,mode,scalar):
  calls.clear();stores.clear();vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
  vm.emu_start(0xba8009,END,count=2000)
  assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
  assert vm.reg_read(REG[0])==want and not stores
  assert [pc for pc,_ in calls]==[0xba8eca,0x4c6bc0][:stages]
  assert all(args==(SNAP,mode,scalar) for _,args in calls)
 count=0
 for mode,category,second in ((5,0,2),(8,0,6),(9,0,5),(27,0,7),(0,0,1),(0,1,2),(0,2,3)):
  # Effective category uses the snapshot byte at +10. Feature flags stay zero.
  for override in (0,1):
   first=(0 if mode==5 else 1) if not override else 1
   vm.mem_write(SNAP,bytes(48));word(SNAP,mode);word(SNAP+20,7);vm.mem_write(SNAP+16,bytes([category]))
   vm.mem_write(0x1b030f7,bytes([override])) # first helper's +AF override
   word(CACHE+12,first);word(CACHE+20,second);word(OLD+20,7)
   invoke(0,2,mode,7);count+=1
   word(CACHE+12,first^1);invoke(1,1,mode,7);word(CACHE+12,first);count+=1
   word(CACHE+20,second^1);invoke(1,2,mode,7);word(CACHE+20,second);count+=1
   word(OLD+20,8);invoke(1,2,mode,7);word(OLD+20,7);count+=1
   # Not a raw snapshot memcmp: OLD fields other than +14 are not consulted.
   vm.mem_write(OLD,b'\xa5'*20);invoke(0,2,mode,7);count+=1
 print(f'PASS {count} native comparison cases: short-circuit first/second derived mismatch, then old +14 scalar; raw old snapshot differences alone do not trigger change. No external calls or non-stack stores; globals seeded, downstream action untested.')

if __name__=='__main__':check()
