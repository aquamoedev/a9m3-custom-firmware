"""Native send routing versus local queue admission. No real IPC delivery.
Native lookup executes; creation allocation failure, uncontended locks and
notification are stubs. Forwarder is stopped
before execution. Diagnostic return is explicitly modeled, not asserted on device.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from audit_native_queue_lookup import TABLE,ENTRY as LOOKUP,STOP as LOOKUP_END,ALLOC as CREATE_ALLOC
ENTRY,END_CODE=0x5bacd0,0x5bae3a
RAM,STACK,END=0x04100000,0x0410f000,0x04110000
QUEUE,MSG,FORWARD=RAM+0x100,RAM+0x1000,RAM+0x8000
ROUTE=0x1b2eaec
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(4)]

def check():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 code=raw[ENTRY-VA_BASE:END_CODE-VA_BASE]
 assert hashlib.sha256(code).hexdigest()=='bab6e308bb1c52a9c898c3bed6482246757018191efed3f8e0060b1df3c14fc9'
 vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
 for lo,n in ((ENTRY&~4095,4096),(RAM,0x12000),(ROUTE&~4095,4096),(0xc86000,4096),(0x65c000,4096)):vm.mem_map(lo,n)
 vm.mem_write(ENTRY,code)
 vm.mem_map(TABLE&~4095,4096) # allocator shares the already mapped send page
 assert hashlib.sha256(raw[LOOKUP-VA_BASE:0xc86654-VA_BASE]).hexdigest()=='4cc17ead717a6e5b8a573bef66b909d8073b72c690047f3561e7532f87a9f5f5'
 vm.mem_write(LOOKUP,raw[LOOKUP-VA_BASE:LOOKUP_END-VA_BASE])
 def word(addr,v):vm.mem_write(addr,struct.pack('<I',v))
 for case,dst,ptr,want in (('null',0x10040193,0,0xfffffc00),('invalid',0x10048193,MSG,0xfffffc00),
                          ('missing',0x10040193,MSG,0xfffffc01),('local',0x10040193,MSG,0),
                          ('local-9004',0x90040193,MSG,0),('missing-9004',0x90040193,MSG,0xfffffc01),
                          ('route-absent',0x80040193,MSG,0),('route-present',0x80040193,MSG,None)):
  vm.mem_write(QUEUE,bytes(64));word(QUEUE+0x1c,0x1234)
  vm.mem_write(TABLE,bytes(0x210))
  if case not in ('missing','missing-9004'):
   word(TABLE+0x110,RAM+0x3000);word(RAM+0x3000+6*4,RAM+0x3100)
   word(RAM+0x3100+2*4,RAM+0x3200);word(RAM+0x3200+3*4,QUEUE)
  payload=bytes(range(16));vm.mem_write(MSG-24,b'\xa5'*24+payload);vm.mem_write(MSG-15,b'\0')
  before=bytes(vm.mem_read(MSG-24,40));word(ROUTE,0)
  if case=='route-present':word(ROUTE,RAM+0x200);word(RAM+0x200,FORWARD|1)
  events=[]
  def hook(m,pc,n,_):
   r=m.reg_read;w=m.reg_write
   if pc==FORWARD:
    assert (r(REG[0]),r(REG[1]))==(dst,MSG);events.append('forward');m.emu_stop();return
   if pc==0xc863b8:
    assert r(REG[0])==0x193;events.append('lookup');return
   elif pc==CREATE_ALLOC:
    assert case in ('missing','missing-9004');events.append('create-failed');w(REG[0],0)
   elif pc in (0xc861fa,0xc86256):
    assert r(REG[0]) in (0x1234,TABLE+0x108)
    events.append(('table-' if r(REG[0])==TABLE+0x108 else '')+('lock' if pc==0xc861fa else 'unlock'));w(REG[0],0)
   elif pc==0xc866b0:
    assert r(REG[0])==QUEUE;events.append('notify');w(REG[0],0)
   elif pc==0x65c6f4:
    assert case=='route-absent';events.append('diagnostic-return');w(REG[0],0)
   elif ENTRY<=pc and pc+n<=END_CODE or LOOKUP<=pc and pc+n<=LOOKUP_END:return
   else:raise AssertionError(('unexamined path',hex(pc)))
   w(a.UC_ARM_REG_PC,r(a.UC_ARM_REG_LR))
  h=vm.hook_add(UC_HOOK_CODE,hook)
  vm.reg_write(REG[0],dst);vm.reg_write(REG[1],ptr);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
  try:vm.emu_start(ENTRY|1,END,count=2000)
  finally:vm.hook_del(h)
  if want is not None:
   assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(REG[0])==want and vm.reg_read(a.UC_ARM_REG_SP)==STACK
  assert events=={'null':[],'invalid':[],'missing':['lookup','table-lock','create-failed','table-unlock'],'local':['lookup','lock','notify','unlock'],
                 'local-9004':['lookup','lock','notify','unlock'],'missing-9004':['lookup','table-lock','create-failed','table-unlock'],'route-absent':['diagnostic-return'],'route-present':['forward']}[case],(case,events)
  if case in ('local','local-9004'):
   assert struct.unpack('<II',vm.mem_read(QUEUE+8,8))==(MSG-24,MSG-24)
   assert bytes(vm.mem_read(MSG-24,40))==bytes(4)+before[4:]
  else:
   assert bytes(vm.mem_read(MSG-24,40))==before and bytes(vm.mem_read(QUEUE+8,8))==bytes(8)
  assert bytes(vm.mem_read(MSG,16))==payload
 print('PASS native send: local invalid/missing failures do not mutate/enqueue; empty local queue links original header, not a copy. 9004 uses local queue while 8004 tail-calls forwarder; absent-route diagnostic returning produces 0 without enqueue. Forwarder/diagnostic semantics and kernel delivery remain unknown.')

if __name__=='__main__':check()
