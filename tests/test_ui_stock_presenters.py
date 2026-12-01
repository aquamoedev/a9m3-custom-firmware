"""Original A9M3 presenter instructions with declared model/widget boundaries.
Tests row storage and No4 text/icon decisions, not a physical screen render.
"""
import argparse,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from test_evf_selected_gamma import component_modules,APWithCP,ap

X=[getattr(ap.A64,'UC_ARM64_REG_X'+str(i)) for i in range(31)]

class UI:
 def __init__(self,folder):
  self.folder=folder
  _,a=component_modules(folder);self.h=APWithCP(*a,0x10000000,{f'{i:02}.json':b'{}' for i in range(18)})
  self.m=self.h.mu;self.bias=self.h.bias;self.stubs={};self.text={};self.bad=[]
  self.base=0x50000000;self.m.mem_map(self.base,0x500000)
  self.pres=self.base;self.view=self.base+0x10000;self.table=self.base+0x20000;self.footer=self.base+0x250000
  self.word=self.base+0x260000
  self.put(self.pres+32,self.view,8)
  with (ap.ROOT.parent/'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so').open('rb') as f:
   e=ELFFile(f);self.parts=[(s['p_vaddr'],s.data()+bytes(s['p_memsz']-s['p_filesz'])) for s in e.iter_segments() if s['p_type']=='PT_LOAD']
  self.m.hook_add(ap.uc.UC_HOOK_CODE,self.hook)
  def invalid(m,kind,addr,n,value,_):
   print('UNMAPPED',hex(m.reg_read(ap.A64.UC_ARM64_REG_PC)-self.bias),hex(addr),n);return False
  self.m.hook_add(ap.uc.UC_HOOK_MEM_INVALID,invalid)
  self.load(0x23ea13c,0x23ea394);self.load(0x23e6b78,0x23e7030)
  self.load(0x7b271a8,0x7b271e8)
  self.load(0x5460000,0x54f0000)
  with (ap.ROOT.parent/'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so').open('rb') as f:
   ef=ELFFile(f)
   for rel in ef.get_section_by_name('.rela.dyn').iter_relocations():
    if rel['r_info_type']==1027 and 0x5460000<=rel['r_offset']<0x54f0000:self.put(self.bias+rel['r_offset'],self.bias+rel['r_addend'],8)
  self.stub(0x2186928,lambda:self.table)
  self.stub(0x1916fd4,lambda:0)
  self.stub(0x193ef88,self.assign)
  self.load(0x7307978,0x7307980)
  footer_type=self.u64(self.bias+0x7307978)
  self.put(self.view+96,footer_type,8);self.put(self.view+112,self.footer,8)
  # Native user-file model expansion is an explicit source fixture. Real
  # presenter owns all row indexing, counts, selection and footer stores.
  for addr in (0x23e98fc,0x23e9ad4,0x23e9ba8):self.stub(addr,self.stock_row)
  for addr in (0x23e69d8,0x23e6a54):self.stub(addr,self.file_fields)
  for name in ('clut_native_text_item','clut_native_init_text_slot','clut_native_assign_text'):
   fn=(lambda:self.table) if name.endswith('text_item') else self.assign if name.endswith('assign_text') else (lambda:0)
   self.stub(self.h.syms[name],fn)
  for name in ('clut_0008_selected_row','clut_0004_selected_row'):self.stub(self.h.syms[name],lambda:self.word)
  self.stub(self.h.syms['a9clut_ap_get_candidates'],self.candidates)
  self.total=18
 def put(self,p,v,n=4):self.m.mem_write(p,int(v).to_bytes(n,'little',signed=False))
 def u64(self,p):return int.from_bytes(self.m.mem_read(p,8),'little')
 def load(self,lo,hi):
  data=next(b[lo-va:hi-va] for va,b in self.parts if va<=lo and hi<=va+len(b))
  for page in range((self.bias+lo)&~4095,(self.bias+hi+4095)&~4095,4096):
   if not any(x<=page<=y for x,y,_ in self.m.mem_regions()):self.m.mem_map(page,4096)
  self.m.mem_write(self.bias+lo,data);self.m.ctl_remove_cache(self.bias+lo,self.bias+hi)
  for addr in list(self.h.stubs):
   if self.bias+lo<=addr<self.bias+hi:del self.h.stubs[addr]
 def stub(self,va,fn):
  addr=self.bias+va
  if not any(x<=addr<=y for x,y,_ in self.m.mem_regions()):self.m.mem_map(addr&~4095,4096)
  self.m.mem_write(addr,bytes.fromhex('c0035fd6'));self.h.stubs.pop(addr,None);self.stubs[addr]=fn
 def hook(self,m,pc,n,_):
  if pc in self.stubs:
   result=self.stubs[pc]()
   if result is not None:m.reg_write(X[0],result)
 def assign(self):
  p,q=self.m.reg_read(X[0]),self.m.reg_read(X[1]);self.text[p]=self.h._read_cstr(q,256);return p
 def stock_row(self):
  i=self.m.reg_read(X[1]);self.text[self.table+i*0x990+0x44]=f'User{i+1}';return 0
 def file_fields(self):self.m.mem_write(self.m.reg_read(X[8]),bytes(40));return 0
 def candidates(self):
  first,count,out,total=(self.m.reg_read(X[i]) for i in range(4));self.put(total,self.total)
  # p4l_candidate filename begins at0; copy only one requested record here.
  if first<self.total and count:self.m.mem_write(out,f'{first:02}.json\0'.encode())
  return 0
 def call(self,va,*args):
  self.h.syms['__native']=va;return self.h.call('__native',*args)
 def lists(self):
  ui=self.h.call('a9clut_ui_get_state');self.put(ui,3)
  for selected in (0,5,6,10,15):
   self.put(self.word,selected);self.put(self.pres+3528,selected)
   self.call(0x23ea13c,self.pres)
   assert self.u64(self.table+0x219e98)==(6<<32)|16
   assert int.from_bytes(self.m.mem_read(self.table+48,4),'little')==selected
   self.h.call('a9clut_hook_slot_list_pres_update',self.pres)
   assert all(self.text[self.table+i*0x990+0x44].startswith(f'LUT {i+1:02}:') for i in range(16))
   assert int.from_bytes(self.m.mem_read(self.table+48,4),'little')==selected
  self.put(ui,7);self.put(self.pres+3528,self.total);self.put(self.pres+14336,0)
  for selected in (0,5,6,17):
   self.put(self.word,selected);self.put(self.pres+14208,selected)
   self.h.call('a9clut_hook_file_pres_update',self.pres)
   assert self.u64(self.table+0x219e98)==(6<<32)|18
   assert int.from_bytes(self.m.mem_read(self.table+48,4),'little')==selected
   assert all(self.text[self.table+i*0x990+0x34c]==f'{i:02}.json' for i in range(18))
  print('PASS native 0008/0004 presenters plus LUT post-update: all16/18 rows, absolute cursor through scroll boundaries, viewport6; no User leakage')

 def selector(self):
  # Execute the real C6 presenter and generic No4 list builder. Unrelated
  # model/style widgets are boundary fixtures; No4 row stores are native.
  for lo,hi in ((0x2269c0c,0x2269eb0),(0x1c87650,0x1c878e0)):self.load(lo,hi)
  for addr in (0x226931c,0x22696bc,0x2269a18):self.stub(addr,lambda:0)
  self.stub(0x22692e8,lambda:0)
  self.stub(0x1bd7134,lambda:self.footer+0x200)
  self.stub(0x21d1a1c,lambda:self.footer+0x600)
  self.stub(0x1c86e30,lambda:self.table)
  self.stub(0x1c99408,lambda:0x200ab60)
  options=self.bias+self.h.syms['a9clut_select_options']
  # Native option records have fixed 0xA8 stride; derive from adjacent IDs.
  stride=next(i for i in range(8,512,8) if int.from_bytes(self.m.mem_read(options+i,4),'little')==0x1426)
  def row():return self.m.reg_read(X[0])-0x1425
  self.stub(0x1c99770,lambda:int.from_bytes(self.m.mem_read(options+stride*row()+64,4),'little'))
  self.stub(0x1c997a0,lambda:int.from_bytes(self.m.mem_read(options+stride*row()+68,4),'little'))
  self.stub(0x1c99438,lambda:int.from_bytes(self.m.mem_read(options+stride*max(0,min(16,row()))+4,4),'little'))
  def enumerate_options():
   out=self.m.reg_read(X[1])
   for i in range(17):self.m.mem_write(out+i*8,struct.pack('<II',0x1425+i,748))
   return 17
  self.stub(0x1c9a688,enumerate_options)
  self.stub(0x1c99cb0,lambda:int(row() not in (0,1,16)))
  self.stub(0x1c99da0,lambda:self.selected)
  self.stub(0x286cb1c,lambda:self.word)
  for addr in (0x2d50cbc,0x2d508c8):self.stub(addr,lambda:0)
  self.put(self.view+120,self.u64(self.bias+0x7307978),8);self.put(self.view+136,self.footer,8)
  for i in range(17):
   self.selected=i;self.put(self.pres+9200,0x5a4);self.put(self.pres+14080,0x1425+i)
   self.call(0x2269c0c,self.pres)
   assert int.from_bytes(self.m.mem_read(self.table+3376,4),'little')==17
   for j in range(17):
    assert self.m.mem_read(self.table+48+4*j,4)==b'\xff'*4
    assert self.m.mem_read(self.table+1072+4*j,4)==b'\xff'*4
    want=0x200a00f if j==0 else 0x200ab70+j-1
    assert int.from_bytes(self.m.mem_read(self.table+2096+4*j,4),'little')==want
    assert self.m.mem_read(self.table+3120+j,1)==bytes([int(j not in (0,1,16))])
   assert int.from_bytes(self.m.mem_read(self.table+3384,4),'little')==i
  print('PASS native C6 presenter + No4 builder: 17 text IDs, no icon IDs, all selection indices and inhibit bytes retained')

 def native_controller(self):
  # Native dispatch remains a real binary lookup, callback bodies are spies.
  for lo,hi in ((0x1b3d94c,0x1b3dfa4),(0x1bfe6f8,0x1bfe780),(0x37d2c00,0x37d4000),(0x5228de0,0x5228f60)):
   self.load(lo,hi)
  for i in range(24):
   addr=self.bias+0x5228de0+i*16;self.put(addr,self.u64(addr)+self.bias,8)
  called=[]
  for target in (0x226c934,0x226ca40,0x226cb60,0x226cc80,0x226a228,0x226a290,0x226a1c4):
   self.stub(target,lambda t=target:called.append(t) or 1)
  ctrl=self.base+0x270000;msg=ctrl+0x1000
  for ev,target in ((0x2010000,0x226c934),(0x2010003,0x226ca40),(0x2010006,0x226cb60),(0x2010009,0x226cc80),(0x2030000,0x226a228),(0x3010000,0x226a290),(0x3010002,0x226a1c4)):
   called.clear();self.call(0x1b3d94c,ctrl,msg,ev);assert called==[target],(hex(ev),called)
  print('PASS native C7 controller event lookup: arrows, reset, touch press/release verified before private interception')

 def detail(self):
  # Execute actual C7 update_screen and helpers. Model query boundaries provide
  # legal stock ST values; our wrapper must replace their presentation only.
  self.load(0x226cfac,0x226ea00)
  self.load(0x3ad3df8,0x3ad4050)
  self.load(0x556f580,0x556f580+107*72)
  props=self.base+0x280000
  self.load(0x7307700,0x7308100)
  for i in range(107):
   p=props+i*0x500
   type_global=self.u64(self.bias+0x556f580+72*i)
   self.put(self.view+24*i,self.u64(self.bias+type_global),8)
   self.put(self.view+24*i+16,p,8)
   record=self.m.mem_read(self.bias+0x556f580+72*i,72)
   x,y,w,h=struct.unpack_from('<4h',record,60)
   self.m.mem_write(p+0x18,struct.pack('<4i',x,y,w,h))
  def accessor():return self.u64(self.u64(self.m.reg_read(X[0]))+16)
  for addr in (0x1bd7134,0x1c004b4,0x214aa20,0x2257374,0x21d1a1c,0x21ab6b0,0x2135324,0x21e0084,0x226cfac):
   self.stubs.pop(self.bias+addr,None);self.load(addr,addr+0xdc)
  self.stub(0x226d77c,lambda:0)
  self.stub(0x1c0185c,lambda:22) # stock contrast cell from controller model
  self.stub(0x2cab4a0,lambda:self.m.reg_read(X[0]))
  # Load the three actual patched BL words; all option-index helpers execute.
  with (self.folder/'lib/appFw.so').open('rb') as f:
   ef=ELFFile(f)
   for site in (0x226d0e4,0x226d2e0,0x226d4d4):
    off,=ef.address_offsets(site,4);f.seek(off);self.m.mem_write(self.bias+site,f.read(4))
  self.stub(0x1c99408,lambda:0x200ab60);self.stub(0x1c99438,lambda:0x2000713)
  self.stubs.pop(self.bias+self.h.syms['clut_native_dialog_widget'],None)
  self.load(self.h.syms['clut_native_dialog_widget'],self.h.syms['clut_native_dialog_widget']+0xdc)
  self.put(self.pres+14160,0x1425);self.put(self.pres+8,0)
  ui=self.h.call('a9clut_ui_get_state');self.put(ui,2)
  self.m.mem_write(ui+60,struct.pack('<8h',0,0,0,0,0,4,3,1))
  self.m.mem_write(ui+20,struct.pack('<8hHH',*([0]*8),100,0))
  ctrl=self.bias+0x7358dc8
  for page in range((self.bias+0x7358da0)&~4095,(ctrl+6*0x5000+4095)&~4095,4096):
   if not any(x<=page<=y for x,y,_ in self.m.mem_regions()):self.m.mem_map(page,4096)
  self.load(0x1f34d04,0x1f34d58)
  saved_sp=self.m.reg_read(ap.A64.UC_ARM64_REG_SP)
  self.m.emu_start(self.bias+0x1f34d04,self.bias+0x1f34d58,count=100)
  self.m.reg_write(ap.A64.UC_ARM64_REG_SP,saved_sp)
  assert [self.u64(self.bias+0x7358da0+8*i)-self.bias for i in range(5)]==[0x7367dd0,0x75bfdd0,0x76d7dd0,0x77efdd0,0x7907dd0]
  self.put(self.bias+0x7358da0,self.pres,8)
  gauge=self.base+0x310000
  self.put(self.view+24*13+8,gauge,8)
  self.put(self.view+24*13+16,gauge+472,8)
  viewobj=self.base+0x270000;vt=viewobj+0x100
  self.put(self.pres+24,viewobj,8);self.put(viewobj,vt,8)
  self.stub(0x1000,lambda:self.repaint.append(True))
  self.put(vt+32,self.bias+0x1000,8);self.repaint=[]
  # Queue preview stays an explicit spy so presenter refresh cannot trigger
  # storage or block on CP; production worker behavior is tested separately.
  self.queued=[];self.stub(self.h.syms['a9clut_ui_queue_preview'],lambda:self.queued.append(True))
  def prop(i):return gauge+472 if i==13 else props+i*0x500
  def cell():return int.from_bytes(self.m.mem_read(ui+76,4),'little')
  def key(ev):self.h.call('a9clut_hook_c7_dispatch',ctrl,0,ev)
  boxes=(22,21,20,19,18,25,24,23,15)
  self.put(prop(10)+0x48,0x207a001)
  original_geometry=[bytes(self.m.mem_read(prop(i)+0x18,16)) for i in range(107)]
  for slot in range(5):
   pslot=self.base+0x380000+slot*0x4000;vslot=self.base+0x3a0000+slot*0x100
   self.m.mem_write(pslot,bytes(self.m.mem_read(self.pres,15000)))
   self.put(pslot+24,vslot,8);self.put(vslot,vt,8)
   self.put(self.bias+0x7358da0+8*slot,pslot,8)
   self.stub(0x1000,lambda:self.repaint.append(self.m.reg_read(X[0])))
   self.h.call('a9clut_hook_c7_dispatch',ctrl+slot*0x5000,0,0x02010000)
   assert self.repaint[-1]==vslot
  for badctrl in (ctrl-1,ctrl+1,ctrl+5*0x5000,ctrl+6*0x5000):
   count=len(self.repaint);self.h.call('a9clut_hook_c7_dispatch',badctrl,0,0x02010009)
   assert len(self.repaint)==count
  for slot in range(1,5):self.put(self.bias+0x7358da0+8*slot,0,8)
  self.put(self.bias+0x7358da0,self.pres,8)
  self.put(ui+76,0);key(0x02030000)
  self.h.call('a9clut_hook_c7_pres_update',self.pres)
  assert [struct.unpack('<4i',self.m.mem_read(prop(j)+0x18,16)) for j in boxes]==[(x,349,w,56) for x,w in zip((14,84,154,224,294,364,426,488,550),(70,70,70,70,70,62,62,62,78))]
  assert struct.unpack('<i',self.m.mem_read(prop(33)+0x18,4))==(20,)
  for i in range(9):
   assert cell()==i,(i,cell())
   assert [self.m.mem_read(prop(j)+48,1)[0] for j in boxes]==[int(j==i) for j in range(9)]
   before=len(self.repaint);key(0x02010000)
   assert len(self.repaint)==before+1
   values=struct.unpack('<8hHH',self.m.mem_read(ui+20,20))
   if i<8:assert values[i]==1
   else:assert values[8]==100
   if i<8:assert int.from_bytes(self.m.mem_read(prop(33)+0x38+12*i,4),'little',signed=True)==(1 if i not in (5,6,7) else (5,4,2)[i-5])
   key(0x02010009)
  assert cell()==0
  key(0x02030000)
  assert self.m.mem_read(ui+20,20)==struct.pack('<8hHH',*([0]*8),100,0)
  # Actual native view-entry indices, not A7M4 names/hitbox assumptions.
  msg=self.base+0x265000
  for i,idx in enumerate(boxes):
   self.m.mem_write(msg,struct.pack('<7I',4,0,0x03010000,idx,0,0xc7,0))
   self.h.call('a9clut_hook_c7_dispatch',ctrl,msg,0x03010000)
   assert cell()==i
  self.ruler_replay(ui,gauge,prop)
  # Strength decrease and saturation at10; repaint and preview remain live.
  for _ in range(12):key(0x02010003)
  assert struct.unpack_from('<H',self.m.mem_read(ui+36,2))==(10,)
  assert int.from_bytes(self.m.mem_read(prop(13)+0x34,4),'little')==0
  key(0x02030000)
  assert self.m.mem_read(ui+20,20)==struct.pack('<8hHH',*([0]*8),100,0)
  mins=(-9,-9,-9,0,-9,0,1,0);maxs=(9,9,9,9,9,9,5,9)
  ups=(56,54,52,50,48,46,44,42,58);downs=(55,53,51,49,47,45,43,41,57)
  for i in range(9):
   self.put(ui+76,i)
   for _ in range(24):key(0x02010003)
   assert self.m.mem_read(prop(downs[i])+44,1)==b'\0'
   if i<8:assert struct.unpack('<i',self.m.mem_read(prop(33)+0x38+12*i,4))[0]==mins[i]
   for _ in range(24):key(0x02010000)
   assert self.m.mem_read(prop(ups[i])+44,1)==b'\0'
   if i<8:assert struct.unpack('<i',self.m.mem_read(prop(33)+0x38+12*i,4))[0]==maxs[i]
  key(0x02030000)
  # Snapshot on actual detail entry, edit, then MENU must restore the entry
  # controls rather than another slot's persisted selection.
  self.put(ui,1);self.put(ui+12,0);self.put(ui+80,1);self.put(ui+128,0)
  initial=struct.pack('<8hHH',2,0,0,0,0,0,0,0,70,0);self.m.mem_write(ui+20,initial)
  assert self.h.call('a9clut_ui_enter_detail')==0
  key(0x02010000);key(0x0201000f)
  assert self.m.mem_read(ui+20,20)==initial and int.from_bytes(self.m.mem_read(ui,4),'little')==1
  assert self.h.call('a9clut_ui_enter_detail')==0
  for event in (0x03010000,0x03010002):
   self.m.mem_write(msg,struct.pack('<7I',4,0,event,38,0,0xc7,0))
   self.h.call('a9clut_hook_c7_dispatch',ctrl,msg,event)
  assert struct.unpack_from('<h',self.m.mem_read(ui+20,2))==(2,),'pointer press/release must not duplicate native button event'
  event=int.from_bytes(self.m.mem_read(prop(38)+0x34,4),'little');key(event)
  assert struct.unpack_from('<h',self.m.mem_read(ui+20,2))==(3,)
  event=int.from_bytes(self.m.mem_read(prop(36)+0x34,4),'little');key(event)
  assert struct.unpack_from('<h',self.m.mem_read(ui+20,2))==(2,)
  self.m.mem_write(msg,struct.pack('<7I',4,0,0x03010000,16,0,0xc7,0))
  self.h.call('a9clut_hook_c7_dispatch',ctrl,msg,0x03010000)
  assert self.m.mem_read(ui+20,20)==initial
  assert self.h.call('a9clut_ui_enter_detail')==0
  key(0x02010000)
  self.put(ui,1);self.put(self.pres+9200,0x5a4)
  self.h.call('a9clut_hook_c6_pres_update',self.pres)
  assert [struct.unpack('<i',self.m.mem_read(prop(13)+0x38+12*i,4))[0] for i in range(8)]==[3,0,0,0,0,4,3,1]
  self.stub(0x1c9c44c,lambda:0) # native ST raw index on inactive page
  self.put(ui,0);self.h.call('a9clut_hook_c7_pres_update',self.pres)
  assert [bytes(self.m.mem_read(prop(i)+0x18,16)) for i in range(107)]==original_geometry
  assert int.from_bytes(self.m.mem_read(prop(10)+0x48,4),'little')==0x207a001
  # Both native portrait orientations recreate their layout. Preserve exact
  # stock box/summary geometry while rotating all private navigation keys.
  self.load(0x556d720,0x556d720+107*72)
  for orientation in (1,2):
   for i in range(107):
    x,y,w,h=struct.unpack('<4h',self.m.mem_read(self.bias+0x556d720+72*i+60,8))
    self.m.mem_write(prop(i)+24,struct.pack('<4i',x,y,w,h))
   portrait_geometry=[bytes(self.m.mem_read(prop(i)+24,16)) for i in range(107)]
   self.put(self.pres+8,orientation);self.put(ctrl+0x180,orientation);self.put(ui,2);self.put(ui+76,0)
   self.h.call('a9clut_hook_c7_pres_update',self.pres)
   for i in range(9):
    assert cell()==i
    assert bytes(self.m.mem_read(prop(boxes[i])+24,16))==portrait_geometry[boxes[i]]
    assert self.m.mem_read(prop(boxes[i])+48,1)==b'\1'
    eff=struct.unpack('<8h',self.m.mem_read(ui+60,16))
    value=eff[i]+struct.unpack('<h',self.m.mem_read(ui+20+2*i,2))[0] if i<8 else int.from_bytes(self.m.mem_read(ui+36,2),'little')//10
    lo=(-9,-9,-9,0,-9,0,1,0,1)[i];hi=(9,9,9,9,9,9,5,9,10)[i]
    assert self.m.mem_read(prop(75 if i==8 else 91-2*i)+44,1)==bytes([int(value<hi)])
    assert self.m.mem_read(prop(76 if i==8 else 92-2*i)+44,1)==bytes([int(value>lo)])
    key(0x2010003) # portrait DOWN -> next cell, not value decrement
   assert cell()==0
   before=struct.unpack('<h',self.m.mem_read(ui+20,2))[0]
   key(0x2010009);assert struct.unpack('<h',self.m.mem_read(ui+20,2))[0]==before+1
   key(0x2010006);assert struct.unpack('<h',self.m.mem_read(ui+20,2))[0]==before
   assert int.from_bytes(self.m.mem_read(prop(38)+52,4),'little')==0x2010009
   assert int.from_bytes(self.m.mem_read(prop(36)+52,4),'little')==0x2010006
   assert int.from_bytes(self.m.mem_read(prop(10)+72,4),'little')==0x207a000
   self.put(ui,0);self.h.call('a9clut_hook_c7_pres_update',self.pres)
   assert [bytes(self.m.mem_read(prop(i)+24,16)) for i in range(107)]==portrait_geometry
   assert int.from_bytes(self.m.mem_read(prop(10)+72,4),'little')==0x207a001
  self.put(self.pres+8,0);self.put(ctrl+0x180,0)
  self.stub(0x1987328,lambda:self.ruler_life.append(('destroy',self.m.reg_read(X[0]))))
  self.stub(0x1944ea0,lambda:self.ruler_life.append(('gauge_destroy',self.m.reg_read(X[0]))))
  self.h.call('a9clut_strength_gauge_destroy',gauge)
  self.ruler_destroyed=True
  assert len([x for x in self.ruler_life if x[0]=='destroy'])==2 and self.ruler_life[-1]==('gauge_destroy',gauge)
  print('PASS five native presenter slots, reject slot5/misalignment; far-right Strength geometry and same-view stock restoration; C6 eight-value summary')
  print('PASS native C7 presenter/helpers + nine-cell wrapper: values/highlights/gauge, immediate view flush for all9 cells, touch indices, strength clamp and reset; preview requests queued, not inline IPC')

 def ruler_replay(self,ui,gauge,prop):
  # Native ruler and both marker transforms run unmodified except the shipped
  # BL to our decorator. Resource/graphics calls are explicit observers, not a
  # pixel-render claim. Native string param initializer executes real code.
  for lo,hi in ((0x34be5f0,0x34be600),(0x1944efc,0x1945314),(0x193402c,0x19340c0),(0x192e658,0x192e70c),(0x1917150,0x1917178),(0x34d8000,0x34d8050),(0x72fab90,0x72fabd0),(0x17c77c8,0x17c7838)):
   self.load(lo,hi)
  self.call(0x17c77c8)
  with (self.folder/'lib/appFw.so').open('rb') as f:
   ef=ELFFile(f);off,=ef.address_offsets(0x1944fa4,4);f.seek(off);self.m.mem_write(self.bias+0x1944fa4,f.read(4))
  images=[];labels=[];life=[]
  self.stub(0x194b658,lambda:0)
  self.stub(0x194c98c,lambda:images.append((self.m.reg_read(X[0]),bytes(self.m.mem_read(self.m.reg_read(X[0])+472,104)))))
  self.stub(0x19869e8,lambda:life.append(('construct',self.m.reg_read(X[0]))))
  self.stub(0x198669c,lambda:life.append(('init',self.m.reg_read(X[0]))))
  self.stub(0x17bdb80,lambda:life.append(('parent',self.m.reg_read(X[0]),self.m.reg_read(X[1]))))
  def label():
   p=self.m.reg_read(X[0])+472
   labels.append((self.h._read_cstr(self.u64(p+56)),bytes(self.m.mem_read(p,88))))
  self.stub(0x19873b8,label)
  for pct in range(10,101,10):
   self.put(ui+36,pct,2);self.put(ui+76,8)
   self.h.call('a9clut_hook_c7_pres_update',self.pres)
   images.clear();labels.clear();self.call(0x1944efc,gauge);self.call(0x1944fb8,gauge)
   assert [t for t,_ in labels]==['100%','10%']
   assert all(b[44]==1 for _,b in labels)
   assert [struct.unpack_from('<4i',b,24) for _,b in labels]==[(-64,-4,68,32),(-64,140,68,32)]
   ruler=images[0][1];marker=images[1][1]
   assert struct.unpack_from('<i',ruler,24)[0]==24 and struct.unpack_from('<i',ruler,32)[0]==24
   assert struct.unpack_from('<H',ruler,52)[0]==24
   assert struct.unpack_from('<i',marker,28)[0]==(10-pct//10)*16,(pct,struct.unpack_from('<4i',marker,24),[(hex(a),struct.unpack_from('<4i',b,24)) for a,b in images])
  assert len([x for x in life if x[0]=='construct'])==2
  self.put(ui+76,0);self.h.call('a9clut_hook_c7_pres_update',self.pres)
  images.clear();labels.clear();self.call(0x1944efc,gauge)
  assert all(b[44]==0 for _,b in labels)
  assert struct.unpack_from('<H',images[0][1],52)[0]==0
  self.put(ui+76,8);self.h.call('a9clut_hook_c7_pres_update',self.pres)
  # Portrait pointer math is the native reverse-axis transform.
  self.put(gauge+3132,1,1)
  for pct in (10,50,100):
   self.put(ui+36,pct,2);self.h.call('a9clut_hook_c7_pres_update',self.pres)
   images.clear();labels.clear();self.call(0x1944efc,gauge);self.call(0x194516c,gauge)
   assert struct.unpack_from('<i',images[1][1],24)[0]==16+(pct//10-1)*16
   assert [struct.unpack_from('<i',b,24)[0] for _,b in labels]==[144,0]
  self.put(gauge+3132,0,1)
  # No child allocation/decorating for any unrelated gauge instance.
  other=gauge+0x10000;self.put(other+516,1,1);self.put(other+520,2)
  images.clear();labels.clear();self.call(0x1944efc,other)
  assert labels==[] and struct.unpack_from('<H',images[0][1],52)[0]==0
  self.ruler_life=life
  print('PASS real gauge ruler/marker instructions: 10 strength steps, 100%/10% native label parameters, legend crop, signed ruler restored; child lifecycle allocation once')

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('components',type=Path);u=UI(p.parse_args().components);u.lists();u.selector();u.native_controller();u.detail()
