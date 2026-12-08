"""Trace successful main-JPEG resource replies into encoder preparation, not pixels.
Stock Thumb slices from the 4.00 IDB. OSAL service and its response contents are
fixture inputs; skip the intervening scalar/size functions, not descriptor copies.
"""
import struct
from unicorn import arm_const as arm
from factory_still_job_buffers import Replay, STOCK, STACK, TASK

SERVICE, MSG, FAILURE=0x80010001,TASK+0xb000,0x4dc362
STUBS=(0x5bbebc,0x68eb76,0xc86a3a,0x68ebba,0x68ebe8,0xbdf3e2)
class Inputs(Replay):
    ranges=((0x4dc32c,0x4dc362,'e55c8f84ae7224c23d02f3cea95c9f781da7b32668c287b3098f6c9eab6d00c2'),
        (0x4dc37e,0x4dc3e2,'0509e3f073b5ca9169646c0a3b7b2b25611b24e107e4bf53d89c5e24eeea6d72'),
        (0x4dc4bc,0x4dc4d2,'2fe8af8c59e8d6f505c8a6395c323ef27a94df2d1065fd4920154e8037076261'),
        (0x4dbb44,0x4dbb88,'2c6ad7626d9d21aa4b18a191018452302e5683965281441966d4a7af9365e908'),
        (0xbb53fe,0xbb546a,'ce0bdb27f88b87278199807d8964e2df11751d2dc78502c649c397d32b30db9b'),
        (0x567da0,0x567f42,'b20d72741e37c8fd16241f5c4b8dcd924a1a20548310293ffd2f0b51229ce7cb'),
        (0xbb3e0c,0xbb3e72,None),(0x6750c0,0x675158,None))
    def __init__(self):
        super().__init__(STOCK)
        for s in STUBS:self.map(s);self.vm.mem_write(s,bytes.fromhex('7047'))
        for s in (0x1b03048,0x1bd4513,0x1bd4be2,0x1b77ca8):self.map(s)
        self.vm.mem_write(0x1bd4513,b'\1') # disable optional trace only
    def check_pc(self,m,pc,n,u):
        if pc not in STUBS:return super().check_pc(m,pc,n,u)
        r=self.reg
        if pc==0x5bbebc:
            assert r('r0')==0x2a and r('r1')==5;self.put(r('r2'),SERVICE)
        elif pc==0x68eb76:
            assert (r('r1'),r('r2'),r('r3'))==(SERVICE,0x61003c,0xd8)
            self.put(r('r0'),1,0,SERVICE,0,MSG);m.mem_write(MSG,bytes(0xd8))
        elif pc==0xc86a3a:
            assert self.words(MSG,1)==(0x2a,) and self.words(MSG+0x14,1)==(0x55,)
            key,=self.words(MSG+8,1);self.calls.append(key);reply=bytearray(0xd8)
            struct.pack_into('<HHHHI',reply,0,0x802a,0,0,0x55,1)
            struct.pack_into('<III',reply,0x18,*self.pairs[key],0x1000)
            if key==self.invalid:struct.pack_into('<H',reply,6,0x54)
            m.mem_write(MSG,bytes(reply))
        m.reg_write(arm.UC_ARM_REG_R0,0) # mapped BX LR returns to the actual caller
    def check(self,input_pair,output_pair,invalid=None,*,keep_task_handles=False):
        if not keep_task_handles:
            self.put(TASK+0x5bf4,0x91000001);self.put(TASK+0x5c10,0x92000002)
        src,=self.words(TASK+0x5bf4,1);dst,=self.words(TASK+0x5c10,1)
        assert src and dst and src!=dst
        self.calls=[]; self.invalid=invalid
        self.pairs={src:input_pair,dst:output_pair}
        self.vm.mem_write(STACK-0x400,bytes(0x800))
        self.run(0x4dc32c,FAILURE if invalid else 0x4dc3e2,r4=TASK,sp=STACK,count=7000)
        assert self.calls==([src] if invalid==src else [src,dst])
        if invalid:
            assert self.reg('r2')==0xfffffffb and self.words(STACK+0x30,4)==(0,0,0,0);return
        assert self.words(STACK+0x30,4)==(*input_pair,*output_pair)
        self.run(0x4dc4bc,0x4dbb88,r4=TASK,r5=0,sp=STACK,count=180)
        sp=self.reg('sp');assert self.words(sp+0xe0,2)==input_pair and self.words(sp+0x110,2)==output_pair
        print('main encoder parameter words:',tuple(map(hex,(*input_pair,*output_pair))))

def main():
    vm=Inputs();a,b,c=(0x5010000,0x5030000),(0x6010000,0x6070000),(0x7010000,0x7030000)
    vm.check(a,b);vm.check(c,b);vm.check(a,c);vm.check(a,b,0x91000001);vm.check(a,b,0x92000002)
    print('PASS: each response pair changed only its encoder input group; invalid first/second descriptor stopped before handoff.')

if __name__=='__main__': main()
