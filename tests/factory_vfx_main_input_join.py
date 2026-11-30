"""Compare the first ordinary VFX destination descriptor with the main encoder input.
Both queries run in one CP VM. A mocked resource service can return the same or a
changed descriptor for the same handle. No VFX execution, ISP or pixel access.
"""
from factory_main_encoder_inputs import Inputs,TASK,STACK

VFX=0x17bcb48
class Join(Inputs):
    ranges=Inputs.ranges+((0x4d836c,0x4d8394,'b6d7ffb7b4076937afab9d6c915a397873ae926e6647b35e8bd8e5278d204658'),
        (0x4d887e,0x4d889c,'1a95a0bc0c1ad0d93e00898dea659b63b4734a59506d539c23e77f0f86e24745'),
        (0x4dac68,0x4dae6c,'0435a193f6fe0bd326ae06b23d753e275978c1ae439bcb723dd96f418e5f469f'))
    def vfx(self,handle,pair,disabled):
        self.calls=[];self.pairs={handle:pair};self.invalid=None
        self.put(TASK+0x5bf4,handle);self.put(TASK+0x66e4,int(disabled))
        self.map(0x1b002d0,0x58);self.map(VFX,0xc90)
        self.vm.mem_write(STACK-0x400,bytes(0x800));self.vm.mem_write(VFX,b'\xa5'*0xc90)
        self.run(0x4d836c,0x4d8394,sp=STACK,r8=TASK,r11=STACK+0x48,count=4000)
        assert self.calls==[handle] and self.words(STACK+0x48+0xf0,2)==pair
        # Rejoin at the builder's call: first descriptor row, VFX enabled in
        # the stage mask; skipped scheduling has not supplied a replacement pair.
        self.run(0x4d887e,0x4dae6a if disabled else 0x4dae22,sp=STACK,r5=TASK,
                 r11=0x20,r8=TASK+0x3000,r10=TASK+0x2000,count=600)
        assert self.reg('r6')==VFX
        words=self.words(VFX+0x170,2)
        assert self.words(VFX+0x168,1)==((0 if disabled else 0x10000),)
        assert words==((0xa5a5a5a5,)*2 if disabled else pair)
        return words

def main():
    vm=Join();key=0x91000001;dst=(0x6010000,0x6070000);a,b=(0x5010000,0x5030000),(0x7010000,0x7030000)
    vm.put(TASK+0x5c10,0x92000002);vm.put(TASK+0x5bfc,0x93000003) # distinct SCN handle
    for old,new,disabled in ((a,a,False),(b,b,False),(a,b,False),(a,a,True)):
        vfx=vm.vfx(key,old,disabled)
        # Same task and lookup key, distinct request to the simulated service.
        vm.check(new,dst,keep_task_handles=True);assert vm.calls==[key,0x92000002]
        enc=vm.words(vm.reg('sp')+0xe0,2)
        assert enc==new and ((vfx==enc)==(not disabled and old==new))
    print('PASS: VFX and main encoder follow two resource queries; a changed second reply breaks equality despite identical task/handle; disabled VFX leaves output pair untouched.')

if __name__=='__main__':main()
