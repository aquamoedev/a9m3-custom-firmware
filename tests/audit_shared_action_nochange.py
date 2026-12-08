"""Join original acquire, derived compare, snapshot update and no-waiter release.
Single-core objects/feature flags are seeded. Diagnostics are stubs. In one
control an external fixture clears the reschedule request before release; the
other stops at the actual scheduler entry. Changed-state 2 releases without old
snapshot update; changed-state 1 stops at the outbound entry with lock held.
No claimed device scheduling, outbound delivery or asynchronous completion.
"""
import hashlib
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from audit_settings_lock_release import SPANS as LOCK_SPANS,UNLOCK
from audit_settings_lock_acquire import CORE_TABLE,MAX_ID,CORE,THREAD,ATTR,PREVIOUS,NODE,SPIN,END
from audit_settings_change_compare import SPANS as COMPARE_SPANS,TABLE,SNAP,OLD,CACHE
from audit_shared_settings_action import SPANS as ACTION_SPANS,STATE,RAM,STACK,REG,LOCK
from audit_4008_outbound import SPANS as MESSAGE_SPANS
from audit_reply_pool_pressure import ALLOC,POOL_ALLOC,WAIT

PRESSURE_SPANS=((0xb7ae98,0xb7aef0,'c0563c77b1a709d9ba1e6f87f7d02eab70928ef44efacb263d4ee5997be25e46'),
 (0x56906c,0x5690e0,'10635e5ae9ca8aa2610c076b4f58bfc2c660575682004b36ac47673d6ff9f7e7'),MESSAGE_SPANS[5])
POOL_CODE=((0x5bb39c,0x5bb468),(0x5bb7dc,0x5bb980),(0x5bc510,0x5bc67e))
QUEUE,POOL=RAM+0x200,RAM+0x400

EXTRA=((0xba7e60,0xba7f1a,'327d145e913d87baa6dd3bba0cd6e41dd5ad01e5ec96b4cb4eaa89246468437d'),
 (0xba7fec,0xba8008,'bcaee72427e8cc217c8193f525270992a5fe3eafdbb4b2ece0954386660a524f'),
 (0xba7e40,0xba7e60,'e34c67d49f88ca8623e83277a5f1f4157fee65f20e7a723bf5e7e650ca55c5f3'),
 (0xba82d0,0xba8302,'0f57ab0ad87727116756d3fb5cc174a1cf0eaeaefebe34a6d8030c66d94354f4'))
SPANS=(*ACTION_SPANS,*COMPARE_SPANS,*LOCK_SPANS,*EXTRA)


def check(changed_state=None,*,pool_pressure=False,send_result=None,native_queue=None):
 assert changed_state in (None,1,2)
 if pool_pressure:assert changed_state==1 and send_result is None
 if send_result is not None:assert changed_state==1 and send_result in (0,0xfffffffb)
 if native_queue is not None:assert changed_state==1 and not pool_pressure and send_result is None and native_queue in ('present','missing')
 allocated=send_result is not None or native_queue is not None
 transport=pool_pressure or allocated
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 vm=Uc(UC_ARCH_ARM,UC_MODE_ARM);vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A15);pages=set()
 def mapping(lo,hi):
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if page not in pages:vm.mem_map(page,4096);pages.add(page)
 for lo,hi,sha in (*SPANS,TABLE,*(PRESSURE_SPANS if transport else ()),*((MESSAGE_SPANS[6],) if allocated else ())):
  data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==sha
  mapping(lo,hi);vm.mem_write(lo,data)
 for lo,n in ((RAM,65536),(CORE_TABLE,16),(MAX_ID,4),(NODE,20),(SPIN,4),(STATE,16),(SNAP,48),(CACHE,32),
              (0x1b03000,4096),(0x1b02d00,4096),(0x1b7441c,4096),(0x1bd441c,4),(0xbdd000,4096),(0x64bfcc,4),(0xb7ae98,4)):
  mapping(lo,lo+n)
 if pool_pressure:
  for lo,hi in POOL_CODE:mapping(lo,hi);vm.mem_write(lo,raw[lo-VA_BASE:hi-VA_BASE])
  for pc in (WAIT,0xc863b8,0x6487e0,0x64a0e4,0xbdf3e2,0xbba6e2,0x5b9c3c,0xc861fa,0xc86256,0x1bd4be5,0x1b1d6b4):mapping(pc,pc+4)
 if native_queue is not None:
  code=raw[0x5bacd0-VA_BASE:0x5bae3a-VA_BASE]
  assert hashlib.sha256(code).hexdigest()=='bab6e308bb1c52a9c898c3bed6482246757018191efed3f8e0060b1df3c14fc9'
  mapping(0x5bacd0,0x5bae3a);vm.mem_write(0x5bacd0,code)
  for pc in (0xc863b8,0xc861fa,0xc86256,0xc866b0):mapping(pc,pc+4)
 if allocated:
  for pc in (0x56906c,0x5bacd0,0x5bb498):mapping(pc,pc+4)
 def word(addr,value):vm.mem_write(addr,struct.pack('<I',value))
 def get(addr):return struct.unpack('<I',vm.mem_read(addr,4))[0]
 settings=RAM+0x1000
 for mode,scalar,first,second in ((3,1,1,1),(8,4,1,6),(9,3,1,5),(27,4,1,7)):
  for clear_request in (False,True):
   vm.mem_write(CORE,bytes(0x500));vm.mem_write(CORE_TABLE,struct.pack('<4I',*([CORE]*4)))
   word(MAX_ID,19);word(CORE,THREAD);word(CORE+4,THREAD);word(CORE+12,1)
   word(THREAD+0x54,PREVIOUS);word(ATTR,0);word(SPIN,0)
   vm.mem_write(NODE,bytes(20));word(NODE,NODE);word(NODE+4,NODE);word(NODE+8,ATTR)
   vm.mem_write(STATE,bytes(16));word(STATE+4,1)
   vm.mem_write(CACHE,bytes(32));word(CACHE+12,first);word(CACHE+20,second)
   vm.mem_write(SNAP,b'\xcd'*24);vm.mem_write(OLD,b'\xa5'*24);word(OLD+20,scalar)
   old_before=bytes(vm.mem_read(OLD,24))
   if changed_state is not None:
    word(CACHE,changed_state);word(CACHE+12,first^1);word(CACHE+8,0xdeadbeef)
   b=bytearray(0xef4)
   for off,value in ((0x148,mode),(0xf4,0),(0xf8,0),(0x1d8,0x42)):struct.pack_into('<I',b,off,value)
   b[0x2c8]=0;vm.mem_write(settings,bytes(b));vm.mem_write(STACK-4096,b'\xa5'*4096)
   events=[];attempts=[];policies=[];sent=[];freed=[]
   output=RAM+0x6000
   if allocated:vm.mem_write(output-24,b'\xa5'*40)
   if native_queue is not None:
    vm.mem_write(QUEUE,bytes(0x100));word(QUEUE+0x1c,0x1234)
    vm.mem_write(output-15,b'\0')
   if pool_pressure:
    vm.mem_write(QUEUE,bytes(0x100));vm.mem_write(POOL,bytes(0x100))
    word(QUEUE+0x18,POOL);word(POOL+0x10,0x1000)
   expected=struct.pack('<4I',mode,0,0,0x42)+bytes([0,0xcd,0xcd,0xcd])+struct.pack('<I',scalar)
   def trace(m,pc,n,_):
    rd=m.reg_read;wr=m.reg_write
    if native_queue is not None:
     if pc in (0xc863b8,0xc861fa,0xc86256,0xc866b0):
      if pc==0xc863b8:
       assert rd(REG[0])==0x193;wr(REG[0],QUEUE if native_queue=='present' else 0);events.append('queue-lookup')
      elif pc==0xc866b0:
       assert rd(REG[0])==QUEUE;events.append('queue-notify');wr(REG[0],0)
      else:
       assert rd(REG[0])==0x1234;events.append('queue-lock' if pc==0xc861fa else 'queue-unlock');wr(REG[0],0)
      wr(a.UC_ARM_REG_PC,rd(a.UC_ARM_REG_LR));return
     if pc==0xb7aed8:
      assert rd(REG[0])==(0 if native_queue=='present' else 0xfffffc01)
      events.append('native-send-return')
    if allocated:
     if pc==0x56906c:
      assert (rd(REG[0]),rd(REG[2]))==(0x90040193,16)
      word(rd(REG[1]),output);wr(REG[0],0);events.append('allocated')
      wr(a.UC_ARM_REG_PC,rd(a.UC_ARM_REG_LR));return
     if pc==0x5bacd0:
      assert (rd(REG[0]),rd(REG[1]))==(0x90040193,output)
      assert get(output-12)==0x90030001 and get(NODE+12)==THREAD
      sent.append(bytes(m.mem_read(output,16)));events.append('send-entry' if native_queue is not None else 'send-return')
      if native_queue is not None:return
      wr(REG[0],send_result);wr(a.UC_ARM_REG_PC,rd(a.UC_ARM_REG_LR));return
     if pc==0x5bb498:
      freed.append((rd(REG[0]),rd(REG[1])));raise AssertionError('unexpected outgoing free')
    if pool_pressure:
     if pc==ALLOC:
      assert (rd(REG[0]),rd(REG[2]))==(0x90040193,16);policies.append(rd(REG[3]));return
     if pc==POOL_ALLOC:
      assert (rd(REG[0]),rd(REG[1]))==(POOL,128);attempts.append(rd(REG[2]));return
     if pc==WAIT:
      assert rd(REG[0])==0xffffffff;events.append('pool-wait');m.emu_stop();return
     if pc in (0xc863b8,0x6487e0,0x64a0e4,0xbdf3e2,0xbba6e2,0x5b9c3c,0xc861fa,0xc86256) or (pc==0xbddfc4 and events):
      if pc==0xc863b8:
       assert rd(REG[0])==0x193;wr(REG[0],QUEUE)
      elif pc in (0x6487e0,0x64a0e4):wr(REG[0],0)
      wr(a.UC_ARM_REG_PC,rd(a.UC_ARM_REG_LR));return
    if pc in (0xbddfc4,0xbddf74):
     events.append('diagnostic-before' if pc==0xbddfc4 else 'diagnostic-after')
     if pc==0xbddf74:assert tuple(rd(r) for r in REG[:3])==(4,0x6012,0 if changed_state is None else 2)
     wr(REG[0],0);wr(a.UC_ARM_REG_PC,rd(a.UC_ARM_REG_LR));return
    if pc==LOCK:events.append('lock')
    if pc==0xba8008:
     assert get(NODE+12)==THREAD and get(THREAD+0x54)==NODE and get(SPIN)==0
     events.append('compare')
    if pc==0xb7ae98:
     assert changed_state==1 and rd(REG[0])==0x2000000 and get(CACHE)==2
     events.append('outbound')
     if not transport:m.emu_stop()
     return
    if pc==UNLOCK:
     assert rd(REG[0])==19 and bytes(m.mem_read(OLD,24))==(expected if changed_state is None else old_before)
     assert get(CACHE+8)==(mode if changed_state is None else 0xdeadbeef);events.append('unlock')
     if clear_request:word(CORE+12,0) # explicit external scheduling-state fixture
    if pc==0x64bfcc:events.append('scheduler');m.emu_stop();return
    assert (native_queue is not None and 0x5bacd0<=pc and pc+n<=0x5bae3a) or any(lo<=pc and pc+n<=hi for lo,hi,_ in SPANS) or (transport and any(lo<=pc and pc+n<=hi for lo,hi in (*POOL_CODE,*((x,y) for x,y,_ in (*PRESSURE_SPANS,MESSAGE_SPANS[6]))))),hex(pc)
   hook=vm.hook_add(UC_HOOK_CODE,trace)
   vm.reg_write(a.UC_ARM_REG_CPSR,0x13);vm.reg_write(REG[0],settings);vm.reg_write(a.UC_ARM_REG_SP,STACK);vm.reg_write(a.UC_ARM_REG_LR,END|1)
   try:vm.emu_start(0xba7527,END,count=5000)
   finally:vm.hook_del(hook)
   assert bytes(vm.mem_read(SNAP,24))==expected
   assert bytes(vm.mem_read(OLD,24))==(expected if changed_state is None else old_before)
   assert get(STATE+4)==2 and get(CACHE)==(0 if changed_state is None else 2)
   assert get(CACHE+8)==(mode if changed_state is None else 0xdeadbeef)
   if changed_state==1 and not allocated:
    assert events==['diagnostic-before','lock','compare','outbound']+(['pool-wait'] if pool_pressure else [])
    if pool_pressure:assert policies==[0,1] and attempts==[0,0,1]
    assert get(NODE+12)==THREAD and get(THREAD+0x54)==NODE and get(SPIN)==0
    assert vm.reg_read(a.UC_ARM_REG_PC)==(WAIT if pool_pressure else 0xb7ae98)
    continue
   assert get(NODE+12)==0 and get(THREAD+0x54)==PREVIOUS and get(SPIN)==0
   assert bytes(vm.mem_read(settings,0xef4))==b
   prefix=['diagnostic-before','lock','compare']
   if allocated:
    assert sent==[struct.pack('<BBHII',5,0xa5,0x403d,0,0x2000000)+bytes([1,0xa5,0xa5,0xa5])]
    assert not freed
    prefix+=['outbound','allocated']
    if native_queue is None:prefix+=['send-return']
    else:
     prefix+=['send-entry','queue-lookup']+(['queue-lock','queue-notify','queue-unlock'] if native_queue=='present' else [])+['native-send-return']
     assert (get(QUEUE+8),get(QUEUE+12))==((output-24,output-24) if native_queue=='present' else (0,0))
     assert get(output-24)==(0 if native_queue=='present' else 0xa5a5a5a5)
   if clear_request:
    assert events==prefix+['unlock','diagnostic-after']
    assert vm.reg_read(a.UC_ARM_REG_PC)==END and vm.reg_read(a.UC_ARM_REG_SP)==STACK and vm.reg_read(REG[0])==1
    assert vm.reg_read(a.UC_ARM_REG_CPSR)&0x80==0
   else:
    assert events==prefix+['unlock','scheduler']
    assert vm.reg_read(a.UC_ARM_REG_PC)==0x64bfcc
 print('PASS 8 shared-action probes; changed_state=',changed_state,'pool_pressure=',pool_pressure,'injected_send_result=',send_result,'native_queue=',native_queue,': state/old-record/lock checks passed; injected send errors do not roll back state or invoke wrapper free. Scheduler and actual delivery remain unexecuted.')

if __name__=='__main__':
 for state in (None,2,1):check(state)
 check(1,pool_pressure=True)
 for rc in (0,0xfffffffb):check(1,send_result=rc)
 for queue in ('present','missing'):check(1,native_queue=queue)
