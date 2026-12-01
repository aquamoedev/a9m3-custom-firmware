"""Installed photo Gamma hooks through native callback, no record substitution."""
import struct
from unicorn import UC_HOOK_CODE,Uc,UC_ARCH_ARM,UC_MODE_ARM
from factory_still_job_buffers import STOCK
from unicorn import arm_const as A
from test_calibrated_strength import expected_gamma

class Gamma:
 def __init__(self,p,image,mapping):
  self.p=p;self.m=p.mu;self.image=image;self.observed=[];self.logs=[];self.cases=0;self.derived_changes=0
  for lo,hi in ((0x686000,0x688000),(0x1090000,0x13c0000),(0x482c20,0x483a26),(0xb70098,0xb700f8),(0x6750c0,0x6758f0)):
   mapping(lo,hi-lo);self.m.mem_write(lo,image[lo-0x108000:hi-0x108000]);self.m.ctl_remove_cache(lo,hi)
  for addr,n in ((0x2040000,0x20000),(0x1ab8000,4096),(0x1bd4000,4096),(0x1b76000,4096),(0x07500000,0x10000),(0xbdf3e2,4)):mapping(addr,n)
  self.cfg=0x07500100;self.work=0x07501000;self.meta=0x07502000
  # Separate unpatched native transform oracle. It receives only independently
  # blended record bytes, never the hook's generated buffer or its output.
  self.ref=Uc(UC_ARCH_ARM,UC_MODE_ARM);self.stock=STOCK.read_bytes()
  for lo,n in ((0x686000,0x2000),(0x482000,0x2000),(0xb70000,0x1000),(0x675000,0x1000),(0x1090000,0x330000)):
   self.ref.mem_map(lo,n);self.ref.mem_write(lo,self.stock[lo-0x108000:lo-0x108000+n])
  for lo,n in ((0x2040000,0x20000),(0x1ab8000,4096),(0x1bd4000,4096),(0x1b76000,4096),(0x07500000,0x20000),(0xbdf000,4096)):
   self.ref.mem_map(lo,n)
  self.ref.hook_add(UC_HOOK_CODE,lambda m,*_:m.reg_write(A.UC_ARM_REG_PC,m.reg_read(A.UC_ARM_REG_LR)),begin=0xbdf3e2,end=0xbdf3e2)
  self.ref_record=None
  def replace(m,pc,n,_):
   if self.ref_record is not None:m.reg_write(A.UC_ARM_REG_R6 if pc==0x482f70 else A.UC_ARM_REG_R4,0x07508000)
  for site in (0x482f70,0x4839ba):self.ref.hook_add(UC_HOOK_CODE,replace,begin=site,end=site)
  def hook(m,pc,n,_):
   if pc==0x482f74:self.observed.append(m.reg_read(A.UC_ARM_REG_R6))
   if pc==0xbdf3e2:
    self.logs.append(m.reg_read(A.UC_ARM_REG_LR));m.reg_write(A.UC_ARM_REG_PC,m.reg_read(A.UC_ARM_REG_LR))
  for addr in (0x482f74,0xbdf3e2):self.m.hook_add(UC_HOOK_CODE,hook,begin=addr,end=addr)
 def run(self,recipe,strength,row,col,direct=True,negative=None):
  cfg=bytearray(64)
  cfg[4]=1;cfg[6]=1;cfg[0x2c]=int(row==0);cfg[0x3b]=1;cfg[0x3a]=col;cfg[0x3c]=int(direct)
  if not direct:cfg[7]=2 # non-neutral native Contrast, not merely direct flag=0
  struct.pack_into('<I',cfg,0xc,0xff);struct.pack_into('<I',cfg,0x28,3)
  if negative=='pp':struct.pack_into('<I',cfg,0xc,1)
  if negative=='hlg':struct.pack_into('<I',cfg,0x18,1)
  if negative=='log':struct.pack_into('<I',cfg,0x1c,1)
  if negative=='disabled':cfg[6]=0
  self.m.mem_write(self.cfg,bytes(cfg));self.m.mem_write(self.work,bytes(0x480));self.m.mem_write(self.meta,bytes(0x40))
  self.observed.clear();self.logs.clear()
  try:self.p.call(0x48371c,1,self.cfg,self.work,self.meta)
  except Exception as exc:raise AssertionError(('gamma PC',hex(self.m.reg_read(A.UC_ARM_REG_PC)),row,col,direct,negative)) from exc
  actual=struct.unpack('<129I',self.m.mem_read(self.work+0x25c,516))
  actual_row=struct.unpack('<I',self.m.mem_read(self.work+0x10,4))[0]
  actual_col=self.m.mem_read(self.work+0x18,1)[0]
  if negative is None:
   assert (actual_row,actual_col)==(row,col)
   ptr=struct.unpack_from('<I',self.image,0x13b94a8-0x108000+28*row+4*col)[0]
   if not ptr:ptr=struct.unpack_from('<I',self.image,0x13b94a8-0x108000+24)[0]
   factory=self.image[ptr-0x108000:ptr-0x108000+576]
   if recipe is None:expected=struct.unpack_from('<129I',factory)
   else:expected=tuple(expected_gamma(recipe,struct.unpack_from('<129I',factory),factory[516:528],strength))
   if not direct and actual!=expected:self.derived_changes+=1
   if direct:assert actual==expected,(row,col,strength,'Y',actual[:4],expected[:4])
   self.ref_record=None
   if recipe is not None:
    record=bytearray(bytes(recipe)+struct.pack('<I',2));record[:516]=struct.pack('<129I',*expected)
    struct.pack_into('<I',record,0x220,expected[-1]);self.ref_record=bytes(record)
   if recipe is not None:
    assert self.observed and self.observed[-1]!=ptr
    assert struct.unpack('<I',self.m.mem_read(self.meta+0x3c,4))==(2,)
  else:self.ref_record=None
  self.ref.mem_write(self.cfg,bytes(cfg));self.ref.mem_write(self.work,bytes(0x480));self.ref.mem_write(self.meta,bytes(0x40))
  if self.ref_record:self.ref.mem_write(0x07508000,self.ref_record)
  for reg,val in ((A.UC_ARM_REG_R0,1),(A.UC_ARM_REG_R1,self.cfg),(A.UC_ARM_REG_R2,self.work),(A.UC_ARM_REG_R3,self.meta),(A.UC_ARM_REG_SP,0x0750f000),(A.UC_ARM_REG_LR,0x07510001)):self.ref.reg_write(reg,val)
  try:self.ref.emu_start(0x48371d,0x07510000,count=300000)
  except Exception as exc:raise AssertionError(('reference PC',hex(self.ref.reg_read(A.UC_ARM_REG_PC)),row,col,direct)) from exc
  assert self.ref.reg_read(A.UC_ARM_REG_PC)==0x07510000
  assert actual==struct.unpack('<129I',self.ref.mem_read(self.work+0x25c,516)),(row,col,strength,direct,negative,'native transform reference')
  assert self.m.mem_read(self.meta+0x28,24)==self.ref.mem_read(self.meta+0x28,24),(row,col,'metadata')
  self.cases+=1
  return actual
