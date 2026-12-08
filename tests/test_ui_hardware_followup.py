"""Native renderer/availability/controller replay for hardware follow-up.
No hardware. Stock model and UXEngine graphics boundaries are declared spies.
"""
import argparse,struct
from pathlib import Path
from test_ui_stock_presenters import UI,X
from test_c7_effect_delivery import Editor,UP,DOWN,LEFT,RIGHT,OK,MENU
from test_evf_selected_gamma import component_modules,ap,cp

class Followup(UI):
 def sparse(self):
  self.selector()
  # Execute actual enumerate wrapper + leaf enumeration + availability chain.
  for lo,hi in ((0x1c9a688,0x1c9a6d0),(0x1c8eb24,0x1c8ecdc),(0x1c9274c,0x1c927fc),(0x1c93928,0x1c939c4),(0x1c8cd04,0x1c8cd24),(0x52c32f8,0x52c3e00)):
   self.load(lo,hi)
  self.stubs.pop(self.bias+0x1c9a688,None)
  self.stub(0x17bafe0,lambda:self.m.mem_write(self.m.reg_read(X[0]),bytes([self.m.reg_read(X[1])&255])*self.m.reg_read(X[2])) or self.m.reg_read(X[0]))
  self.stub(0x17bb130,lambda:self.m.mem_write(self.m.reg_read(X[0]),bytes(self.m.mem_read(self.m.reg_read(X[1]),self.m.reg_read(X[2])))) or self.m.reg_read(X[0]))
  vt=self.bias+0x52c32f8
  # Actual vtable slots; model lookup alone is a bounded fixture.
  for off in (704,408,2616):self.put(vt+off,self.u64(vt+off)+self.bias,8)
  leaf=self.bias+self.h.syms['a9clut_select_look_leaf'];options=self.bias+self.h.syms['a9clut_select_options']
  self.stub(0x1100,lambda:leaf);self.put(vt+16,self.bias+0x1100,8)
  self.stub(0x1104,lambda:options+0xb0*(self.m.reg_read(X[1])-0x1425));self.put(vt+1776,self.bias+0x1104,8)
  self.stub(0x1108,lambda:1);self.put(vt+1712,self.bias+0x1108,8)
  self.stub(0x110c,lambda:0);self.put(vt+736,self.bias+0x110c,8)
  self.stub(0x1ca3564,lambda:1) # current mode's static availability flag
  self.stub(0x284dba4,lambda:self.word);self.stub(0x284dc6c,lambda:self.word+4)
  st=self.h.call('a9clut_ap_get_state')
  # Discover field offsets from the source-backed ELF through valid imports,
  # rather than inventing cache offsets: import directly into sparse slots.
  assert self.h.request(ap.REQ_SCAN)==0
  # UI base fixture's {} files cannot import; use a real authored JSON fixture.
  self.h.sd_files['00.json']=(ap.ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes()
  self.h.sd_files['01.json']=(ap.ROOT/'build/a7m4-public-looks/filters_fuji_velvia.json').read_bytes()
  assert self.h.request(ap.REQ_SCAN)==0
  self.selected=0;self.put(self.word,0x1425);self.put(self.word+4,748)
  self.put(self.pres+9200,0x5a4);self.put(self.pres+14080,0x1425)
  self.call(0x2269c0c,self.pres)
  assert int.from_bytes(self.m.mem_read(self.table+3376,4),'little')==1
  assert int.from_bytes(self.m.mem_read(self.table+2096,4),'little')==0x200a00f
  assert self.h.request(ap.REQ_IMPORT,0,0)==0
  assert self.h.request(ap.REQ_IMPORT,5,1)==0
  self.stub(0x1c99cb0,lambda:0)
  for visible in ([0,1,6],):
   for selected,raw in enumerate(visible):
    self.selected=selected;self.put(self.word,0x1425+raw);self.put(self.word+4,748)
    self.put(self.pres+9200,0x5a4);self.put(self.pres+14080,0x1425+raw)
    try:self.call(0x2269c0c,self.pres)
    except Exception:
     print('FAIL PC',hex(self.m.reg_read(ap.A64.UC_ARM64_REG_PC)-self.bias),'LR',hex(self.m.reg_read(X[30])-self.bias),flush=True);raise
    assert int.from_bytes(self.m.mem_read(self.table+3376,4),'little')==len(visible)
    assert [int.from_bytes(self.m.mem_read(self.table+2096+4*i,4),'little') for i in range(len(visible))]==[0x200a00f,0x200ab70,0x200ab75]
  print('PASS stock C6 native enumeration executes production avail callbacks: sparse Off/1/6 only')

 def native_geometry(self):
  # Real composite initializer/renderer supplies both internal item rectangles.
  self.load(0x17c6660,0x17c7170);self.load(0x72f9a60,0x72fa660)
  self.call(0x17c6660)
  self.load(0x193c9e8,0x193ce38);self.load(0x34d1fe0,0x34d2060)
  obj=self.base+0x400000;vt=obj+0x9000
  self.put(obj,vt,8);self.put(obj+516,1,1);self.put(obj+520,1);self.put(obj+620,0)
  self.stub(0x1200,lambda:self.portrait_flag);self.put(vt+400,self.bias+0x1200,8)
  self.stub(0x1204,lambda:self.m.reg_read(X[0])+472)
  self.stub(0x1208,lambda:0)
  childvt=vt+0x200
  for off,fn in ((320,0x1204),(328,0x1208),(336,0x1208)):self.put(childvt+off,self.bias+fn,8)
  for i in range(8):
   self.put(obj+524+12*i,i);self.put(obj+528+12*i,0)
   for j in range(2):
    child=obj+0xa000+(2*i+j)*0x1000
    self.put(child,childvt,8);self.put(obj+28592+16*i+8*j,child,8)
  for portrait in (0,1):
   self.portrait_flag=portrait;self.call(0x193c9e8,obj)
   boxes=[(14,349,70,56),(84,349,70,56),(154,349,70,56),(224,349,70,56),(294,349,70,56),(364,349,62,56),(426,349,62,56),(488,349,62,56)]
   origin=(20,361)
   if portrait:boxes=[(352,y,116,h) for y,h in zip((12,70,127,184,241,298,355,412),(58,57,57,57,57,57,57,58))];origin=(363,25)
   for i,box in enumerate(boxes):
    for j in range(2):
     child=self.u64(obj+28592+16*i+8*j)
     x,y,w,h=struct.unpack('<4i',self.m.mem_read(child+472+24,16));x+=origin[0];y+=origin[1]
     bx,by,bw,bh=box
     assert bx<=x and by<=y and x+w<=bx+bw and y+h<=by+bh,(portrait,i,j,(x,y,w,h),box)
     if j:assert int.from_bytes(self.m.mem_read(child+472+72,4),'little')==0x207a000
  # Execute actual drag-frame renderer: style1 supplies all three images;
  # old style10 has no unselected outline (the shared strip drew that instead).
  self.load(0x198d96c,0x198daa4);self.load(0x34dedb8,0x34dee80)
  images=[]
  self.stub(0x194b658,lambda:0)
  self.stub(0x194c98c,lambda:images.append(bytes(self.m.mem_read(self.m.reg_read(X[0])+472,104))))
  frame=self.base+0x3d0000
  for w,h in ((70,56),(62,56),(78,56),(116,58),(116,50)):
   for selected in (0,1):
    self.put(frame+504,w);self.put(frame+508,h);self.put(frame+516,1,1);self.put(frame+520,selected,1);self.put(frame+524,1)
    images.clear();self.call(0x198d96c,frame)
    assert struct.unpack_from('<2i',images[0],32)==(w,h)
    assert struct.unpack_from('<I',images[0],60)[0]==(0x2002550 if selected else 0x200254e)
  print('PASS stock drag-frame renderer: native per-cell outline/highlight resources and geometry for all landscape/portrait box sizes')
  print('PASS actual eight-item renderer: all icon/value rectangles fit landscape and portrait boxes; native text color white')

 def orientation(self):
  # Execute actual controller direction/dial handlers, not just event IDs.
  for lo,hi in ((0x3ad3400,0x3ad4000),(0x226c934,0x226cfac),(0x2268f30,0x2269214)):
   self.load(lo,hi)
  for addr in range(0x226c934,0x226cfac,4):self.stubs.pop(self.bias+addr,None)
  called=[]
  self.stub(0x226a1f0,lambda:2);self.stub(0x226a4d4,lambda:0)
  for target in (0x226ac24,0x1bcb1d4,0x1bcb26c,0x1bcb0a8,0x1bcb13c,0x226a148,0x2268dcc):
   self.stub(target,lambda t=target:called.append((t,self.m.reg_read(X[1]))) or 1)
  ctrl=self.base+0x350000
  for portrait in (0,1,2):
   self.put(ctrl+0x180,portrait)
   for target,want in ((0x226c934,(0x1bcb1d4,None) if portrait else (0x226ac24,0)),(0x226ca40,(0x1bcb26c,None) if portrait else (0x226ac24,1)),(0x226cb60,(0x226ac24,1) if portrait else (0x1bcb0a8,None)),(0x226cc80,(0x226ac24,0) if portrait else (0x1bcb13c,None)),(0x226cd8c,(0x226ac24,0)),(0x226ce6c,(0x226ac24,1))):
    called.clear();self.call(target,ctrl);assert called[-1][0]==want[0] and (want[1] is None or called[-1][1]==want[1]),(portrait,hex(target),called)
   for target,direction in (((0x22690a0,0),(0x2269148,1)) if portrait else ((0x2268f30,0),(0x2268ff8,1))):
    called.clear();self.call(target,ctrl);assert called==[(0x2268dcc,direction)]
  print('PASS stock C7 portrait UP/DOWN cells, LEFT-/RIGHT+; dials invariant; C6 portrait LEFT/RIGHT list')
  # scr7246 is deliberately a fixed landscape list in both layout banks.
  # Unlike C6/C7, its stock dispatch maps Up/Down in either orientation.
  for h,v,count in ((0x5701058,0x5700d40,10),(0x56ffb40,0x56ff870,9)):
   self.load(h,h+72*count);self.load(v,v+72*count)
   assert self.m.mem_read(self.bias+h+72+60,8)==self.m.mem_read(self.bias+v+72+60,8)==struct.pack('<4h',17,103,615,301)
  for entry,end,table,vt,up,down in ((0x1b81bb0,0x1b82208,0x388c6b0,0x5273ca0,0x23e96fc,0x23e97c8),(0x1b80f00,0x1b81558,0x388a470,0x5273410,0x23e623c,0x23e6344)):
   self.load(entry,end);self.load(table&~4095,(table&~4095)+4096);self.load(vt,vt+0x200)
   self.load(0x1bfe6f8,0x1bfe780)
   for i in range(32):self.put(self.bias+vt+16*i,self.u64(self.bias+vt+16*i)+self.bias,8)
   for target in (up,down):self.stub(target,lambda t=target:called.append(t) or 1)
   for portrait in (0,1,2):
    self.put(ctrl+0x180,portrait)
    for ev,target in ((UP,up),(DOWN,down)):
     called.clear();self.call(entry,ctrl,0,ev);assert called==[target]
  print('PASS scr7246_0008/0004 fixed landscape geometry and Up/Down dispatch in both orientation states')


def navigation(folder):
 c,a=component_modules(folder)
 files={n+'.json':(ap.ROOT/'build/a7m4-public-looks'/('filters_fuji_'+n+'.json')).read_bytes() for n in ('acros','velvia')}
 for populated in (False,True):
  h=Editor(*a,0x10000000,files);h.peer=cp.CpUnicornHarness(*c);h.peer.call(h.peer.syms['a9clut_cp_boot_init'])
  assert h.request(ap.REQ_SCAN)==0
  if populated:
   assert h.request(ap.REQ_IMPORT,0,0)==0 and h.request(ap.REQ_IMPORT,5,1)==0
  assert h.call('a9clut_ui_open_selector')==0
  for portrait in (0,1,2):
   h.put(h.ctrl+0x180,portrait)
   prev,nextkey=(LEFT,RIGHT) if portrait else (UP,DOWN)
   for ev in (nextkey,0x201004c,0x2050000,0x3010010):
    for want in ([0,5,16]*3 if populated else [16]*9):
     h.key(ev);assert h.word(12)==want,(portrait,hex(ev),h.word(12),want)
   for ev in (prev,0x201004d,0x2050001,0x3010011):
    for want in ([5,0,16]*3 if populated else [16]*9):
     h.key(ev);assert h.word(12)==want
   msg=h.scratch+0x1f000
   for row,want in enumerate([16,0,5] if populated else [16]):
    h.mu.mem_write(msg,struct.pack('<7I',4,0,0x20f0001,0,9,0xc6,row))
    h.call('a9clut_hook_c6_dispatch',h.ctrl,msg,0x20f0001);assert h.word(12)==want
   last=h.word(12)
   for row in (3,6,16,255):
    h.mu.mem_write(msg,struct.pack('<7I',4,0,0x20f0001,0,9,0xc6,row))
    h.call('a9clut_hook_c6_dispatch',h.ctrl,msg,0x20f0001);assert h.word(12)==last
   h.key(nextkey) # last visible -> Off for next orientation
  print('PASS sparse/all-empty production C6 navigation and touch',populated)

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('components',type=Path);args=p.parse_args();u=Followup(args.components);u.sparse();u.native_geometry();u.orientation();navigation(args.components)
