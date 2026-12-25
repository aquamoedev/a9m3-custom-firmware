"""C6/C7 input -> owner worker -> real native AP encoders -> CP LUT replay.
OS/model getters are explicit fixtures; no hardware or pixel claims.
"""
import argparse,json,struct
from pathlib import Path
from test_evf_selected_gamma import component_modules,APWithCP,ap,cp
from test_packaged_live_adjustments import attach_live,expect_frames,ST_DEFAULTS
from factory_live_origin_receive import LiveOriginReceiver,OUTER,RETURN,TABLE
from factory_still_batch_receive import COLORS,SETTINGS
from still_send_scope import OrdinarySend
from unified_gamma_replay import Gamma
from unified_live_gamma_replay import LiveGamma
from elftools.elf.elffile import ELFFile
from unicorn import arm_const as A

UP,DOWN,LEFT,RIGHT,OK,MENU=0x2010000,0x2010003,0x2010006,0x2010009,0x201000c,0x201000f

class Editor(APWithCP):
 def __init__(self,*args):
  super().__init__(*args)
  self.ui=self.call('a9clut_ui_get_state');self.ctrl=self.scratch+0x10000;self.pres=self.scratch+0x14000
  self.opt=self.scratch+0x8100;self.labels=[]
  self.put(self.opt,0x1425)
  self.put(self.ctrl+0x170,self.ctrl+0x400,8);self.put(self.ctrl+0x400,self.ctrl+0x500,8)
  for i in (0,4):self.put(self.ctrl+0x500+8*i,self.ret_sentinel,8)
  self.put(self.pres+32,self.pres+0x100,8)
  for name in ('clut_orig_c6_pres_update','clut_orig_c6_dispatch','clut_orig_c7_dispatch','clut_native_c6_opt_id','clut_native_dialog_widget','clut_native_assign_text'):
   a=self.bias+self.syms[name]
   if not any(lo<=a<=hi for lo,hi,_ in self.mu.mem_regions()):self.mu.mem_map(a&~4095,4096)
   self.mu.mem_write(a,bytes.fromhex('c0035fd6'));self.stubs[a]=name
   self.mu.hook_add(ap.uc.UC_HOOK_CODE,self._on_code,begin=a,end=a)
 def put(self,p,v,n=4):self.mu.mem_write(p,int(v).to_bytes(n,'little'))
 def word(self,off):return struct.unpack('<I',self.mu.mem_read(self.ui+off,4))[0]
 def _on_code(self,mu,addr,n,data):
  name=self.stubs.get(addr)
  if name=='clut_native_c6_opt_id':mu.reg_write(ap.A64.UC_ARM64_REG_X0,self.opt)
  elif name=='clut_native_dialog_widget':mu.reg_write(ap.A64.UC_ARM64_REG_X0,self.scratch+0x18000)
  elif name=='clut_native_assign_text':self.labels.append(self._read_cstr(mu.reg_read(ap.A64.UC_ARM64_REG_X1),129))
  elif name in ('clut_orig_c6_pres_update','clut_orig_c6_dispatch','clut_orig_c7_dispatch'):pass
  else:super()._on_code(mu,addr,n,data)
 def key(self,event):return self.call('a9clut_hook_c7_dispatch' if self.word(0)==2 else 'a9clut_hook_c6_dispatch',self.ctrl,0,event)
 def paint(self):self.call('a9clut_hook_c6_pres_update',self.pres)
 def drain(self):
  job=self.registered_jobs[-1][1];self.callback(job,2)
 def settings(self):return struct.unpack('<8hHH',self.mu.mem_read(self.ui+20,20))

def run(folder):
 c,a=component_modules(folder)
 raw=(ap.ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes();doc=json.loads(raw)
 host=Editor(*a,0x10000000,{'a.json':raw,'b.json':(ap.ROOT/'build/a7m4-public-looks/filters_fuji_velvia.json').read_bytes()});peer=cp.CpUnicornHarness(*c);host.peer=peer;peer.call(peer.syms['a9clut_cp_boot_init'])
 assert host.request(ap.REQ_SCAN)==0 and host.request(ap.REQ_IMPORT,0,0)==0
 assert host.request(ap.REQ_IMPORT,5,1)==0
 assert host.call('a9clut_ui_open_selector')==0
 host.key(DOWN);host.drain();assert host.word(12)==0
 host.key(RIGHT);assert host.word(0)==2
 names=('contrast','highlights','shadows','fade','saturation','sharpness','sharpness_range','clarity')
 defaults=[doc['defaults'][n] for n in names]
 image=(folder/'cp/cpapp-b.bin').read_bytes();mu=peer.mu
 def mapping(lo,n):
  for page in range(lo&~4095,(lo+n+4095)&~4095,4096):
   if not any(x<=page<=y for x,y,_ in mu.mem_regions()):mu.mem_map(page,4096)
 rx=LiveOriginReceiver(peer,image)
 for _,_,_,lo,hi,_,_ in COLORS:
  mapping(lo,hi-lo);mu.mem_write(lo,image[lo-0x108000:hi-0x108000]);mu.ctl_remove_cache(lo,hi)
 mapping(SETTINGS,0x1000)
 # Reload patched live-origin handler after loading native scalar ranges.
 mu.mem_write(0x38749c,image[0x38749c-0x108000:0x3874cc-0x108000]);mu.ctl_remove_cache(0x38749c,0x3874cc)
 def receive_frames(frames,expected):
  assert rx.receive(frames[0])
  for frame in frames[1:]:
   cmd=struct.unpack_from('<H',frame,2)[0]
   entry=next(TABLE+20*i for i in range(0x166) if struct.unpack_from('<H',image,TABLE-0x108000+20*i)[0]==cmd)
   mu.mem_write(rx.addr,frame)
   for reg,val in ((A.UC_ARM_REG_SP,peer.STACK_TOP-0x400),(A.UC_ARM_REG_R4,rx.addr),(A.UC_ARM_REG_R5,entry+8)):mu.reg_write(reg,val)
   mu.emu_start(OUTER|1,RETURN,count=4000);assert mu.reg_read(A.UC_ARM_REG_PC)==RETURN
  byname={name:struct.unpack('<b',mu.mem_read(SETTINGS+off,1))[0] for name,_,_,_,_,off,n in COLORS if n==1}
  assert [byname[n] for n in names]==expected
 with (folder/'lib/appFw.so').open('rb') as f:
  ef=ELFFile(f)
  def instruction(va):
   off,=ef.address_offsets(va,4);f.seek(off);return f.read(4)
  send_insn,entry_insn=instruction(0x33276d8),instruction(0x31c9590)
  sender=OrdinarySend(host,send_insn,entry_insn)
 gamma=Gamma(peer,image,mapping);live_gamma=LiveGamma(peer,image,mapping)
 # Establish the ordinary published native frame before first LUT activation,
 # as the camera and the existing unified-consumer regression do.
 live_gamma.run(None,100)
 outputs={}
 with attach_live(host,folder) as live:
  # Execute the actual worker refresh envelope -> D1 constructor -> native
  # registration. Dispatch the registered object, not a manually invented job.
  host.stubs.pop(host.bias+0x24e62cc,None)
  for address in (0x24e62cc,0x3097f54):live.page(address)
  def allocate():
   size=(live.reg(0)+15)&~15;p=host.heap_ptr;host.heap_ptr+=size;live.result(p)
  live.bind(0x17bd760,allocate)
  live.inputs(adjustments=ST_DEFAULTS)
  def drain_worker_and_refresh():
   jobs=[j for j in host.registered_jobs if j[2]!=0xd1]
   host.callback(jobs[-1][1],2)
   refresh=[j for j in host.registered_jobs if j[2]==0xd1]
   assert refresh,'worker failed to register native D1 refresh'
   frames=live.dispatch(refresh[-1][1]);assert len(frames)==9
   return frames
  def delivered():
   delta=host.settings();s=delta[8]
   expected=[]
   for default,d,base in zip(defaults,delta[:8],ST_DEFAULTS):
    n=(default+d)*s+base*(100-s);expected.append((n+50)//100 if n>=0 else -((-n+50)//100))
   # Both real constructor controls: +2c is the contrast table index,
   # +30 is its selector. Cover the former all-eight rejection (index=2)
   # and the table path which previously discarded Contrast.
   for table_index,selector in ((0,0),(2,0),(0,1),(2,1),(6,1),(21,1)):
    live.inputs(adjustments=ST_DEFAULTS)
    live.word(live.model+12,0);live.word(live.model+16,table_index);live.word(live.model+20,selector)
    live.construct();frames=live.dispatch()
    expect_frames(frames,live.sequence,0,expected);live.sequence+=1
   receive_frames(frames,expected)
   # OrdinarySend stops before transport; restore its hook while native batch
   # framing executes, then restore the live transport boundary afterwards.
   host.stubs[live.bias+0x33258d0]=live.transport_stub
   try:
    for mode,flag,idx in ((0,0,0),(1,1,0),(1,1,5),(1,1,6)):
     packet=sender.run(expected,native_values=ST_DEFAULTS,mode=mode,flag=flag,idx=idx)
   finally:host.stubs.pop(live.bias+0x33258d0,None)
   assert rx.direct(),'native CP eligibility lost before Gamma'
   live_gamma.run(doc['parameters']['live']['gamma']['records'][0],s)
   photo=gamma.run(doc['parameters']['photo']['gamma']['records'][6],s,0,6)
   import factory_evf_mode2 as consumer
   live_bytes=bytes(mu.mem_read(consumer.OUT+consumer.OUT_Y0,4)+mu.mem_read(consumer.OUT+consumer.OUT_Y_REST,512))
   outputs[s]=(live_bytes,photo)
   print('DELIVERY',delta,'=>',expected,'native CP writes + live/still Gamma PASS',flush=True)
   return frames
  initial=delivered()
  for i in range(8):
   host.key(UP);drain_worker_and_refresh();frames=delivered();assert frames[1+i][8]!=initial[1+i][8],(i,host.settings())
   host.key(RIGHT)
  # Exercise Contrast +9 through C7, then restore +1.
  host.key(RIGHT)
  for _ in range(8):host.key(UP)
  drain_worker_and_refresh();assert host.settings()[0]==9;delivered()
  for _ in range(8):host.key(DOWN)
  drain_worker_and_refresh();host.key(LEFT)
  for pct in (50,10):
   while host.settings()[8]>pct:host.key(DOWN)
   drain_worker_and_refresh();delivered()
  assert len({outputs[s][0] for s in (100,50,10)})==3
  assert len({outputs[s][1] for s in (100,50,10)})==3
  host.key(OK);drain_worker_and_refresh();host.paint();assert host.word(0)==1 and host.word(124)==0,host.word(124)
  host.key(DOWN);assert host.word(12)==5
  drain_worker_and_refresh();host.key(RIGHT);assert host.word(0)==2
  host.key(OK);drain_worker_and_refresh();host.paint();assert host.word(124)==0
  host.key(UP);assert host.word(12)==0
  host.key(UP);assert host.word(12)==16
  host.key(DOWN);assert host.word(12)==0
  drain_worker_and_refresh();host.key(RIGHT);assert host.word(0)==2
  host.key(OK);drain_worker_and_refresh();host.paint();assert host.word(124)==0
  host.key(OK);drain_worker_and_refresh();assert host.word(0)==0
  saved=dict(host.internal_fs)
  # Resume is non-blocking; the first real ordinary send registers restore.
  host.call('a9clut_hook_power_quiesce');peer.call(peer.syms['a9clut_cp_boot_init']);host.call('a9clut_hook_power_resume')
  before=len(host.registered_jobs);live.inputs(adjustments=ST_DEFAULTS);live.construct();live.dispatch()
  assert len(host.registered_jobs)==before+1
  drain_worker_and_refresh();assert host.internal_fs==saved
  delivered()
  # Live A9M3 mem suspend/resume WITHOUT PCM quiesce: AP RAM survives while CP cold-boots.
  # sequence_power_on (a9clut_hook_power_on) must invalidate stale CP state, bump cp_session,
  # and schedule BOOT_RESTORE + D1 refresh directly without waiting for another mode entry.
  ap_st=host.call('a9clut_ap_get_state')
  sess_before=struct.unpack_from('<I',host.mu.mem_read(ap_st+728,4))[0]
  peer.call(peer.syms['a9clut_cp_boot_init'])
  before=len(host.registered_jobs)
  host.call('a9clut_hook_power_on')
  sess_after=struct.unpack_from('<I',host.mu.mem_read(ap_st+728,4))[0]
  synced_after=struct.unpack_from('<I',host.mu.mem_read(ap_st+20,4))[0]
  assert sess_after==sess_before+1 and synced_after==0,(sess_before,sess_after,synced_after)
  assert len(host.registered_jobs)==before+1
  drain_worker_and_refresh();assert host.internal_fs==saved
  delivered()
  # Normal mem suspend/resume WITH sequence_power_off -> CP cold-boot -> sequence_power_on:
  # power_off bumps session once; power_on must not double-bump and still schedules restore.
  sess_before=struct.unpack_from('<I',host.mu.mem_read(ap_st+728,4))[0]
  host.call('a9clut_hook_power_off')
  sess_off=struct.unpack_from('<I',host.mu.mem_read(ap_st+728,4))[0]
  assert sess_off==sess_before+1
  assert struct.unpack_from('<I',host.mu.mem_read(ap_st+20,4))[0]==0
  peer.call(peer.syms['a9clut_cp_boot_init'])
  before=len(host.registered_jobs)
  host.call('a9clut_hook_power_on')
  assert struct.unpack_from('<I',host.mu.mem_read(ap_st+728,4))[0]==sess_off
  assert len(host.registered_jobs)==before+1
  drain_worker_and_refresh();assert host.internal_fs==saved
  delivered()
 # True cold VM: only durable filesystem copied, no AP RAM/cache survives.
 cold=Editor(*a,0x40000000,{});cold.internal_fs=dict(saved)
 cold.peer=cp.CpUnicornHarness(*c);cold.peer.call(cold.peer.syms['a9clut_cp_boot_init'])
 with attach_live(cold,folder) as coldlive:
  cold.call('a9clut_hook_power_resume');assert not cold.registered_jobs and not cold.rpc_log
  coldlive.inputs(adjustments=ST_DEFAULTS);coldlive.construct();coldlive.dispatch()
  assert len(cold.registered_jobs)==1
  cold.drain()
  coldlive.construct();frames=coldlive.dispatch()
  expect_frames(frames,coldlive.sequence,0,ST_DEFAULTS) # +1 at10% rounds to factory ST
  active=cold.scratch+0x2000
  assert cold.call('a9clut_ap_frame_selection',active,0)==1
  assert cold.internal_fs==saved
  # Reopened durable controls retain all deltas and strength, without SD files.
  assert cold.call('a9clut_ui_open_selector')==0
  assert cold.settings()==(1,1,1,1,1,1,1,1,10,0)
  # An explicit Off replaces a queued restore, never vice versa.
  cold.call('a9clut_hook_power_quiesce');cold.call('a9clut_hook_power_resume')
  coldlive.construct();coldlive.dispatch();job=cold.registered_jobs[-1][1]
  ticket=cold.call('a9clut_worker_submit',ap.REQ_OFF,16,0,0,0);assert ticket
  cold.callback(job,2);assert cold.poll(ticket)==0
  coldlive.construct();frames=coldlive.dispatch();expect_frames(frames,coldlive.sequence,0,ST_DEFAULTS)
  assert cold.call('a9clut_ap_frame_selection',active,0)==0
 # Cold boot where only enter_rec_still_mode_proc (0x31C9590) runs (no prior 0x325451C live send).
 for reverse_order in (False, True):
  cold_still=Editor(*a,0x44000000,{});cold_still.internal_fs=dict(saved)
  cold_still.peer=cp.CpUnicornHarness(*c);cold_still.peer.call(cold_still.peer.syms['a9clut_cp_boot_init'])
  still_probe=OrdinarySend(cold_still,send_insn,entry_insn)
  assert cold_still.call('a9clut_menu_select_getter')==0
  if not reverse_order:
   cold_still.call('a9clut_hook_power_resume');assert not cold_still.registered_jobs and not cold_still.rpc_log
   # Early missing manager must NOT consume saved_restore_armed.
   saved_mgr=cold_still.mock_manager;cold_still.mock_manager=0
   still_probe.run(ST_DEFAULTS,native_values=ST_DEFAULTS,apply=False,receive=False,during=lambda:None)
   assert not cold_still.registered_jobs
   cold_still.mock_manager=saved_mgr
   still_probe.run(ST_DEFAULTS,native_values=ST_DEFAULTS,apply=False,receive=False,during=lambda:None)
  else:
   # Reverse boot order: 0x31C9590 runs BEFORE a9clut_hook_power_resume().
   still_probe.run(ST_DEFAULTS,native_values=ST_DEFAULTS,apply=False,receive=False,during=lambda:None)
   assert not cold_still.registered_jobs
   cold_still.call('a9clut_hook_power_resume')
  assert len(cold_still.registered_jobs)==1
  # Second power hook in same session must not schedule a duplicate restore.
  cold_still.drain()
  assert cold_still.call('a9clut_menu_select_getter')==1
  active_s=cold_still.scratch+0x2000
  assert cold_still.call('a9clut_ap_frame_selection',active_s,0)==1
  jobs_after=len(cold_still.registered_jobs)
  cold_still.call('a9clut_hook_power_resume');assert len(cold_still.registered_jobs)==jobs_after
  assert cold_still.call('a9clut_ui_open_selector')==0
  assert cold_still.settings()==(1,1,1,1,1,1,1,1,10,0)
 # Cold boot where CP is initially NOT_READY on first BOOT_RESTORE, then becomes ready after 6s.
 cold_nr=Editor(*a,0x48000000,{});cold_nr.internal_fs=dict(saved)
 cold_nr.peer=cp.CpUnicornHarness(*c)  # not booted yet -> NOT_READY
 still_nr=OrdinarySend(cold_nr,send_insn,entry_insn)
 cold_nr.call('a9clut_hook_power_resume')
 still_nr.run(ST_DEFAULTS,native_values=ST_DEFAULTS,apply=False,receive=False,during=lambda:None)
 assert len(cold_nr.registered_jobs)==1
 cold_nr.drain()
 assert cold_nr.call('a9clut_menu_select_getter')==1
 active_nr=cold_nr.scratch+0x2000
 assert cold_nr.call('a9clut_ap_frame_selection',active_nr,0)==0
 cold_nr.peer.call(cold_nr.peer.syms['a9clut_cp_boot_init'])
 # Early retry before 5s backoff expires must NOT burn a retry slot.
 still_nr.run(ST_DEFAULTS,native_values=ST_DEFAULTS,apply=False,receive=False,during=lambda:None)
 assert len(cold_nr.registered_jobs)==1
 cold_nr.seconds+=6
 still_nr.run(ST_DEFAULTS,native_values=ST_DEFAULTS,apply=False,receive=False,during=lambda:None)
 assert len(cold_nr.registered_jobs)==2
 cold_nr.drain()
 assert cold_nr.call('a9clut_ap_frame_selection',active_nr,0)==1
 print('PASS C7 production UI edits change all eight native AP/CP wire scalars, same-slot live/photo LUT Strength; save returns ready C6; cold/resume restore from internal storage')

if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('components',type=Path);run(p.parse_args().components)
