"""Original BK4 binding initializer. Supplied blobs are synthetic, not a
recovered camera parameter database. No length validation or loader is modeled.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
ENTRY,STOP,ROOT=0x5b4060,0x5b40d8,0x1b2e9d8
RAM,STACK,END=0x04000000,0x0410f000,0x04110000

def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 code=raw[ENTRY-VA_BASE:STOP-VA_BASE]
 assert hashlib.sha256(code).hexdigest()=='73fb2c6d535c19cf543911839f83b8a718e781629af175ffd3a4624a91a2a130'
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
 for lo,n in ((ENTRY&~4095,4096),(ROOT&~4095,4096),(RAM,0x120000)):vm.mem_map(lo,n)
 vm.mem_write(ENTRY,code);writes=[]
 def step(m,pc,n,_):assert ENTRY<=pc and pc+n<=STOP,hex(pc)
 def write(m,t,addr,n,value,u):
  if not STACK-4096<=addr<STACK:writes.append((addr,n,value))
 vm.hook_add(UC_HOOK_CODE,step);vm.hook_add(UC_HOOK_MEM_WRITE,write)
 for address in (RAM,RAM+0x10000):
  for groups in (0,2,6):
   for magic in (b'BK4',b'BK3',b'bad'):
    blob=bytearray(4096);blob[12:15]=magic;struct.pack_into('<I',blob,16,groups)
    vm.mem_write(address,bytes(blob));vm.mem_write(ROOT,struct.pack('<III',0x11111111,0x22222222,0x33333333));writes.clear()
    vm.reg_write(a.UC_ARM_REG_R0,address);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
    vm.emu_start(ENTRY|1,END,count=100)
    assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
    if magic==b'BK4':
     assert vm.reg_read(a.UC_ARM_REG_R0)==0
     expected=(address,address+256,address+256+groups*6)
     assert writes==[(ROOT+i*4,4,v) for i,v in enumerate(expected)]
    else:
     assert vm.reg_read(a.UC_ARM_REG_R0)==0xffffffff
     expected=(address,0x22222222,0x33333333)
     assert writes==[(ROOT,4,address)] # not transactional on invalid signature
    assert struct.unpack('<III',vm.mem_read(ROOT,12))==expected
    assert bytes(vm.mem_read(address,4096))==blob
 print('PASS 18 native blob binding probes: BK4 publishes base/group/record pointers, records follow 6-byte group rows. Invalid signature returns -1 after changing base only; no rollback. Synthetic data, no actual 04000000 loader or parameter content proof.')

if __name__=='__main__':check()
