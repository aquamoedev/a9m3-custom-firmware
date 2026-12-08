"""Original 4023 action message and failure propagation, not kernel delivery.
Diagnostics, allocator and send are explicit stubs. Native zeroing/copy and
error/free control flow execute. An action return of zero does not prove delivery.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE

SPANS=((0xbba690,0xbba6cc,'251a1154b28279e969295e61872596e0deaf884953216c260b26d7d5f8e9434c'),
 (0xbb97e8,0xbb97f2,'a17ba9e6fe9e1c5207cf620f09a58f55c04cc8d9f2aa5f08d6f735bdfb3ad6e4'),
 (0x507474,0x5074da,'ae362e7359771cb113e32e7cf52eaaf5b65d4f0b05085801dd19f4782be3f96e'))
ALLOC,SEND,FREE,TRACE,DIAG=0x5bb39c,0x5bacd0,0x5bb498,0xbba798,0x507a54
RAM,STACK,END=0x04100000,0x0410f000,0x04110000
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(4)]

def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 for lo,hi,digest in SPANS:assert hashlib.sha256(raw[lo-VA_BASE:hi-VA_BASE]).hexdigest()==digest
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);vm.mem_map(VA_BASE,(len(raw)+4095)&~4095);vm.mem_write(VA_BASE,raw)
 vm.mem_map(RAM,0x12000)
 for value in (0,0x12345678):
  for fault in ('none','allocate','send'):
   events=[];captured=[];wire=struct.pack('<8I',0,0x8306,0,0,value,0,0,0)
   output=RAM+0x1000
   def code(m,pc,n,_):
    r=m.reg_read;w=m.reg_write
    if pc==TRACE:
     assert r(REG[0])==0x900302d9 and bytes(m.mem_read(r(REG[1]),32))==wire
     captured.append(bytes(m.mem_read(r(REG[1]),32)));events.append('trace');w(REG[0],0)
    elif pc==ALLOC:
     assert (r(REG[0]),r(REG[2]),r(REG[3]))==(0x900302d9,32,1)
     events.append('alloc')
     if fault=='allocate':w(REG[0],0xfffffc01)
     else:m.mem_write(r(REG[1]),struct.pack('<I',output));w(REG[0],0)
    elif pc==SEND:
     assert (r(REG[0]),r(REG[1]))==(0x900302d9,output)
     assert bytes(m.mem_read(output,32))==wire
     captured.append(bytes(m.mem_read(output,32)));events.append('send');w(REG[0],0xfffffffb if fault=='send' else 0)
    elif pc==FREE:
     assert fault=='send' and (r(REG[0]),r(REG[1]))==(0x900302d9,output)
     events.append('free');w(REG[0],0)
    elif pc==DIAG:
     assert fault=='send';events.append('diagnostic');w(REG[0],0)
    elif any(lo<=pc and pc+n<=hi for lo,hi,_ in SPANS) or 0x6750c0<=pc<0x6758ec:return
    else:raise AssertionError(('unexamined instruction',hex(pc)))
    w(a.UC_ARM_REG_PC,r(a.UC_ARM_REG_LR))
   vm.mem_write(output,b'\xa5'*32);vm.mem_write(STACK-4096,b'\xcd'*4096)
   hook=vm.hook_add(UC_HOOK_CODE,code)
   vm.reg_write(REG[0],value);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
   try:vm.emu_start(0xbba691,END,count=4000)
   finally:vm.hook_del(hook)
   assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK
   assert vm.reg_read(REG[0])==0 # action discards helper errors
   assert events=={'none':['trace','alloc','send'],'allocate':['trace','alloc'],'send':['trace','alloc','send','free','diagnostic']}[fault]
   if fault=='allocate':assert bytes(vm.mem_read(output,32))==b'\xa5'*32
   assert captured==[wire]*(1 if fault=='allocate' else 2)
 print('PASS 4023 action: exact 32-byte 8306 message to 900302D9, allocation policy 1, send failure frees once, allocation failure does not copy/send; outer returns zero on every modeled outcome. Kernel waits and diagnostic sink not executed.')

if __name__=='__main__':check()
