"""Installed ordinary EVF Gamma publication and mode2 consumption in shared VM."""
import struct
import factory_evf_rebuild as producer
import factory_evf_mode2 as consumer
import test_evf_gamma_reuse as slots
from factory_evf_st_row import produced_params
from test_calibrated_strength import expected_gamma
from unicorn import arm_const as A

class LiveGamma:
 def __init__(self,p,image,mapping):
  self.p=p;self.m=p.mu;self.image=image;self.count=0;self.initial=None
  for lo,hi in (*producer.CODE,*slots.CODE,*consumer.CONSUMER,*consumer.COPY):
   mapping(lo,hi-lo);self.m.mem_write(lo,image[lo-slots.BASE:hi-slots.BASE]);self.m.ctl_remove_cache(lo,hi)
  for lo,n in ((0x2059000,0x3000),(0x204f000,0x3000),(0x205e000,4096),(0x1ab8000,4096),(0x1bd4000,4096),(0x1b76000,4096),(consumer.RAM,4096),(consumer.OUT,0xc000)):
   mapping(lo,n)
  self.word(producer.CALLBACK_SLOT,producer.CALLBACK|1);self.word(consumer.CALLBACK_SLOT,0xb70453)
  self.word(consumer.ARGS,consumer.CONTEXT);self.word(consumer.CONTEXT+0x124,consumer.OUT)
  self.gate=consumer.RAM+0x400;self.word(self.gate,1)
  self.params=produced_params(producer.STOCK.read_bytes(),1,0)
  ptr=struct.unpack_from('<I',image,0x13b94a8-slots.BASE+24)[0]
  self.stock=image[ptr-slots.BASE:ptr-slots.BASE+576]
 def word(self,addr,v):self.m.mem_write(addr,struct.pack('<I',v))
 def step(self,start,end,arg=0):
  for reg,v in ((A.UC_ARM_REG_SP,self.p.STACK_TOP-0x100),(A.UC_ARM_REG_LR,self.p.RET_SENTINEL|1),(A.UC_ARM_REG_R0,arg)):self.m.reg_write(reg,v)
  self.m.emu_start(start|1,end,count=500000)
  assert self.m.reg_read(A.UC_ARM_REG_PC)==end
 def run(self,recipe,strength):
  m=self.m;before=m.mem_read(slots.ACTIVE,1)[0]
  m.mem_write(slots.PARAMS,self.params if not self.count else b'\0'+self.params[1:])
  self.step(producer.ENTRY,slots.AFTER_READY)
  assert m.mem_read(slots.SLOTS[before^1]+slots.READY,1)==b'\1'
  self.step(consumer.PUBLISH,consumer.AFTER_PUBLISH,self.gate)
  self.step(consumer.ENTRY,self.p.RET_SENTINEL,consumer.ARGS)
  y=bytes(m.mem_read(consumer.OUT+consumer.OUT_Y0,4)+m.mem_read(consumer.OUT+consumer.OUT_Y_REST,512))
  stock_y=struct.unpack_from('<129I',self.stock)
  expected=stock_y if recipe is None else tuple(expected_gamma(recipe,stock_y,self.stock[516:528],strength))
  assert y==struct.pack('<129I',*expected),('live Gamma',strength)
  self.count+=1
