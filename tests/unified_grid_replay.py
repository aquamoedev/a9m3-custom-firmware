"""Installed grid hook -> native producer/state machine -> native packer.
Context and calibration are fixtures; no mock replaces grid algorithm calls.
"""
import struct
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as A

class Grid:
 def __init__(self,peer,image,mapping):
  self.p=peer;self.m=peer.mu;self.map=mapping
  peer.stubs.pop(0x245b80,None) # execute original prologue/body, not legacy unit stub
  for lo,hi in ((0x6757b4,0x6758f0),(0x245b78,0x246c40),(0x7a7122,0x7a7172),(0x484a38,0x484a7a),(0x2749b8,0x2749ec),(0x1160d1c,0x1160d1c+810),(0xd73d10,0xd73d58)):
   mapping(lo,hi-lo);self.m.mem_write(lo,image[lo-0x108000:hi-0x108000]);self.m.ctl_remove_cache(lo,hi)
  self.order=struct.unpack('<405H',image[0x1160d1c-0x108000:0x1160d1c-0x108000+810])
  mapping(0x183a000,4096)
  mapping(0x1b7e000,0x2000) # native grid backing: explicit neutral calibration fixture
  self.base=0x07400000;mapping(self.base,0x10000)
  self.calls=[];self.trace=[]
  def hook(m,pc,n,_):
   if pc in (0x24601c,0x246450):self.calls.append(pc)
  self.h= self.m.hook_add(UC_HOOK_CODE,hook)
 def word(self,p,v):self.m.mem_write(p,struct.pack('<I',v))
 def run(self,photo,color,grid,strength):
  b=self.base+(0x8000 if photo else 0)
  a,h,inner,g,desc,ctrl,slot,flags,hw,sram=[b+x for x in (0,0x100,0x1000,0x1800,0x2000,0x2400,0x2c00,0x2d00,0x3000,0x4000)]
  # Retain native work control and SRAM between selections to detect residue.
  self.m.mem_write(a,struct.pack('<3I',h,inner,0));self.m.mem_write(h,bytes(0xc00))
  self.m.mem_write(h+1,bytes([int(photo)]));self.m.mem_write(h+0x2f,b'\x08')
  self.word(h+0x204,hw);self.word(h+0x20c,hw);self.word(hw+0x184,0xf3830000)
  self.m.mem_write(inner,bytes(0x700));self.m.mem_write(inner+0xc,b'\x08')
  self.m.mem_write(g,struct.pack('<6I',0,desc+0x300,desc,ctrl,slot,flags))
  self.m.mem_write(desc+4,bytes([color]));self.word(ctrl+0x6b0,sram)
  self.calls.clear()
  # One photo invocation, or enough ordinary passes to traverse the live
  # five-state sequence; no state reset between these invocations.
  for _ in range(1 if photo else 5):
   # Native frame-completion input: acknowledge the packed live frame at
   # state4. This is a producer handshake fixture, not a bypass of packing.
   if not photo and self.m.mem_read(ctrl+0x27,1)==b'\x04':self.m.mem_write(h+0xac1,b'\x01')
   try:self.p.call(0x245b78,a,g)
   except Exception as exc:raise AssertionError(('grid PC',hex(self.m.reg_read(A.UC_ARM_REG_PC)),self.calls,self.trace,hex(self.m.reg_read(A.UC_ARM_REG_R6)),bytes(self.m.mem_read(desc+0x184,6)).hex())) from exc
  enabled=self.m.mem_read(desc+0x18,1)[0]
  if grid is None:
   # ST descriptor mode zero selects a native calibration grid, not a null
   # pointer. Its neutral fixture must replace any prior custom SRAM values.
   if color==0:
    assert enabled==int(not photo),(photo,color,'native ST',enabled)
    index=2 if photo else 0
    assert bytes(self.m.mem_read(sram+index*0x654,1620))==bytes(1620),'custom grid residue'
   else:assert enabled==0,(photo,color,'native disable',enabled)
   return
  assert enabled==1,(photo,color,'enable',enabled,self.calls)
  index=2 if photo else 0
  actual=bytes(self.m.mem_read(sram+index*0x654,1620));expected=[0]*405
  def scale(v):return (v*strength+50)//100 if v>=0 else -((-v*strength+50)//100)
  for k in range(5):
   for i in range(9):
    for j in range(9):
     x,y,z=[scale(plane[k][i][j])&127 for plane in grid]
     expected[self.order[(k*9+i)*9+j]]=((x<<20)|(y<<10)|z)<<2
  assert actual==struct.pack('<405I',*expected),(photo,color,strength,'packed grid',self.calls)
  assert 0x246450 in self.calls
