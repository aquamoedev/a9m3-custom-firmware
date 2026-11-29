"""Replay the factory EVF mode-record copy and compare the resulting Gamma.

Constructor callbacks, gate inputs and slice order are supplied by the fixture.
The final word is passed to the separate bounded EVF object/row replay.
No sensor mode, Creative Look selection, or scheduling is inferred.
"""
import hashlib
import struct

import unicorn as uc
from unicorn import arm_const as arm

from factory_evf_color_space_copy import BASE, PAGE, STAGING as S, M, RAM, SP, STOCK_SHA
from factory_evf_rebuild import FactoryEvfRebuild
from factory_evf_st_row import produced_params


class Replay:
    def __init__(self, stock, spans, data=()):
        assert hashlib.sha256(stock).hexdigest() == STOCK_SHA
        self.mu = mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        self.spans = spans
        self.calls = []
        pages = {p for lo,hi in spans for p in range(lo & -PAGE,hi,PAGE)}
        for p in pages:
            mu.mem_map(p,PAGE)
            mu.mem_write(p,stock[p-BASE:p-BASE+PAGE])
            mu.mem_protect(p,PAGE,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        for p in {p for lo,hi in data for p in range(lo & -PAGE,hi,PAGE)} - pages:
            mu.mem_map(p,PAGE)
            mu.mem_write(p,stock[p-BASE:p-BASE+PAGE])
            mu.mem_protect(p,PAGE,uc.UC_PROT_READ)
        for addr,size in ((S,0x2400),(M,0x2400),(RAM,PAGE)):
            lo = addr & -PAGE
            mu.mem_map(lo,((addr+size+PAGE-1)&-PAGE)-lo,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        mu.hook_add(uc.UC_HOOK_CODE,self.check)

    def check(self, mu, addr, n, _data):
        assert any(lo <= addr and addr+n <= hi for lo,hi in self.spans),hex(addr)
        if addr == 0x6750c0:
            self.calls.append(tuple(mu.reg_read(r) for r in
                                    (arm.UC_ARM_REG_R0,arm.UC_ARM_REG_R1,arm.UC_ARM_REG_R2)))

    def word(self,addr):
        return struct.unpack('<I',self.mu.mem_read(addr,4))[0]

    def put(self,addr,v):
        self.mu.mem_write(addr,struct.pack('<I',v))

    def run(self,lo,stop,**regs):
        for k,v in regs.items():
            self.mu.reg_write(getattr(arm,'UC_ARM_REG_'+k.upper()),v)
        self.mu.emu_start(lo|1,stop,count=40000)
        assert self.mu.reg_read(arm.UC_ARM_REG_PC) == stop,hex(lo)


PUBLISH_SPANS = [(0xbc41b4,0xbc427a),(0xbc4524,0xbc458e),(0x52dfc0,0x52dfda),
             (0x52be2a,0x52be4e),(0x52e216,0x52e21e),(0x52ec14,0x52ec22),
             (0xbc8fde,0xbc8fee),(0x6750c0,0x675178)]


def publish(vm,condition):
    """Pass an existing candidate through both copies and return the EVF work word."""
    candidate,queued,current = S+0x145c,S+0x18e0,S+0xfd0
    vm.calls.clear()
    vm.run(0xbc8fde,0xbc8fee,r9=S,r2=0x484,sp=SP)
    assert vm.word(queued+0x20) == vm.word(candidate+0x20)
    vm.put(S+0x1dfc,condition)
    vm.run(0x52dfc0,0x52dfda,r9=S,r2=0x1e09)
    assert vm.mu.mem_read(S+0x1e09,1) == bytes([condition==0])
    vm.run(0x52be2a,0x52beae if condition else 0x52be4e,r10=S)
    assert vm.mu.mem_read(S+0x1459,1) == bytes([condition==0])
    vm.run(0x52e216,0x52e21e,r9=S)
    assert vm.word(SP+0xb4) == S+0xfb0
    vm.run(0x52ec14,0x52ec22,r4=M)
    assert vm.calls == ([(queued,candidate,0x484)] + ([] if condition else [(current,queued,0x484)])
                        + [(M+0xfb0,S+0xfb0,0x10ac)])
    assert vm.word(M+0xff0) == vm.word(current+0x20)
    return vm.word(M+0xff0)


def main():
    factory = FactoryEvfRebuild()
    vm = Replay(factory.stock,PUBLISH_SPANS)
    candidate,current = S+0x145c,S+0xfd0
    vm.put(current+0x20,2)
    previous = 2
    cases = [
        # Same constructor callback twice: first keep old type, then publish.
        (0xbc41f8,0xbc458f,0,1),(0xbc41f8,0xbc458f,0,0),
        (0xbc41b4,0x516169,1,2),(0xbc41b4,0x516169,1,0),
        (0xbc4524,0x523875,2,0),
    ]
    for entry,callback,kind,condition in cases:
        vm.put(candidate+0x20,0xffffffff)
        vm.run(entry,0xbc427a,r0=0,r1=1,r5=callback,r6=candidate,sp=SP)
        assert vm.word(candidate+0x20) == kind
        observed = publish(vm,condition)
        final = previous if condition else kind
        assert observed == final
        params = produced_params(factory.stock,observed,0)
        work,meta = factory.rebuild(active_bank=0,params_snapshot=params)
        row,endpoint = (0,130946) if final else (10,122368)
        assert (meta.main_row,meta.column,work.y[-1]) == (row,6,endpoint)
        print(f'callback={callback:#x} candidate={kind} condition={condition}: '
              f'EVF field {previous}->{observed}, Gamma row {row}/6, endpoint {endpoint}')
        previous = observed


if __name__ == '__main__':
    main()
