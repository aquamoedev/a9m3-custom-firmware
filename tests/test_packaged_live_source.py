"""Replay the two real AP construction branches into the same ordinary style sender."""
import argparse
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from test_evf_selected_gamma import component_modules, ap

def check(folder):
    _,a=component_modules(folder)
    h=ap.ApUnicornHarness(*a,0x10000000,{})
    bias,mu=h.bias,h.mu
    X=[getattr(ap.A64,f'UC_ARM64_REG_X{i}') for i in range(31)]
    rd=lambda i:mu.reg_read(X[i])
    def word(p,v): mu.mem_write(p,struct.pack('<I',v))
    def reserve(p):
        if not any(lo<=p<=hi for lo,hi,_ in mu.mem_regions()):mu.mem_map(p&~4095,4096)
    def bind(va,fn):
        p=bias+va; reserve(p); mu.mem_write(p,bytes.fromhex('c0035fd6'))
        mu.hook_add(ap.uc.UC_HOOK_CODE,lambda m,*_:fn(),begin=p,end=p)
    with (folder/'lib/appFw.so').open('rb') as f:
        elf=ELFFile(f)
        def page(va):
            va=va&~4095
            off,=elf.address_offsets(va,4096)
            f.seek(off); reserve(bias+va);mu.mem_write(bias+va,f.read(4096))
        for va in (0x2fb9778,0x32544e0,0x32c996c,0x3332244,0x3317718,0x450a470,0x420b3f0,
                   0x54ced78,0x54cafb8):
            page(va)
        for va,dst in ((0x54ced78,0x545dd88),(0x54cafb8,0x420b3f0)):
            mu.mem_write(bias+va,struct.pack('<Q',bias+dst))
        # Model lookup tables and trace records are process input; table addresses
        # referenced by the real encoder/constructor are read from the packaged ELF.
        def missing(m,kind,addr,size,val,data):
            if kind==ap.uc.UC_MEM_READ_UNMAPPED and bias<=addr<bias+0x5600000:
                page(addr-bias);return True
            return False
        mu.hook_add(ap.uc.UC_HOOK_MEM_INVALID,missing)
        mem=h.scratch+0x24000; data=mem+0x100
        obj=mem+0x1000
        other=obj+0x100
        seq=0x80000020
        native=[]; lock_stack=[]
        def guard_enter():lock_stack.append(rd(0))
        def guard_exit():assert lock_stack.pop()==rd(0)
        bind(0x2d50cbc,guard_enter);bind(0x2d508c8,guard_exit)
        bind(0x3320378,lambda:mu.reg_write(X[0],seq))
        for va,offset in ((0x28770fc,0),(0x2853234,4),(0x28575d4,8),(0x285285c,12),
                          (0x2857624,16),(0x28607e0,20),(0x2865d4c,0x40),(0x2865d60,0x200)):
            bind(va,lambda off=offset:mu.reg_write(X[0],data+off))
        for va in range(0x2865dc4,0x2865edd,0x28):
            for address in (va,va+0x14):
                bind(address,lambda:mu.reg_write(X[0],data+0x400))
        bind(0x2cab4a0,lambda:mu.reg_write(X[0],{0x10:0,0x11:16,0x12:17}.get(rd(0),rd(0))))
        for va in (0x3459860,0x3459920,0x3458b08):bind(va,lambda:None)
        # Use the factory style leaf, rather than the general harness's style spy.
        # Only replace its transport; the other eight message wrappers are not under test.
        h.stubs.pop(bias+0x3332244,None)
        h.stubs.pop(bias+0x33258d0,None)
        bind(0x33258d0,lambda:native.append(bytes(mu.mem_read(rd(1),rd(2)))))
        for va in range(0x32c99ac,0x32c9b6d,0x40):
            bind(va,lambda:word(rd(1),0))
        h.syms.update(ctor=0x2fb9778,dispatch=0x32544e0)
        def construct(o,gate,slot,base):
            word(data,gate);word(data+4,slot);word(data+8,1);word(data+12,1)
            word(data+0x40+4*({0x12:17}.get(slot,slot)),base)
            word(data+0x210,base)
            h.call('ctor',o)
            assert not lock_stack
        def send(o):h.call('dispatch',o)
        def inspect(want):
            dest=mem+0x2000
            mu.mem_write(dest,b'?'*12)
            assert h.call('a9clut_ap_last_ordinary_live',dest)==bool(want)
            assert bytes(mu.mem_read(dest,12))==(struct.pack('<3I',*want) if want else b'?'*12)
        def frame():
            assert len(native[-1])==12 and struct.unpack_from('<H',native[-1],2)[0]==0x402f
            return native[-1]
        construct(obj,0,0,0);send(obj);inspect((seq,0,0));first=frame()
        construct(obj,1,0,0);send(obj);inspect(None);assert frame()==first
        for slot,base,val in ((10,0,0),(0x12,0xb,0x14)):
            seq+=1;construct(obj,0,slot,base);send(obj)
            inspect((seq,slot,base));assert frame()[8]==val
        seq+=1;construct(obj,0,0,0)
        seq+=1;construct(other,1,0,0);send(obj);inspect(None)
        seq+=1;construct(obj,0,0,0);send(obj);inspect((seq,0,0))
        # Suspend a genuine send inside the factory transport. A second
        # construction can finish, but neither overlapping send may publish.
        seq+=1;construct(obj,0,0,0)
        mu.reg_write(X[0],obj)
        mu.reg_write(ap.A64.UC_ARM64_REG_SP,h.stack_top-0x400)
        mu.reg_write(X[30],h.ret_sentinel)
        transport=bias+0x33258d0
        pause=mu.hook_add(ap.uc.UC_HOOK_CODE,lambda m,*_:m.emu_stop(),begin=transport,end=transport)
        mu.emu_start(bias+h.syms['dispatch'],h.ret_sentinel,count=30000)
        mu.hook_del(pause)
        assert mu.reg_read(ap.A64.UC_ARM64_REG_PC)==transport
        saved=mu.context_save();h.stack_top-=0x20000
        inspect(None);seq+=1;construct(other,0,0,0);send(other);inspect(None)
        h.stack_top+=0x20000;mu.context_restore(saved)
        mu.emu_start(transport,h.ret_sentinel,count=30000)
        assert mu.reg_read(ap.A64.UC_ARM64_REG_PC)==h.ret_sentinel
        inspect(None);send(other);inspect(None)
        seq+=1;construct(obj,0,0,0);send(obj);inspect((seq,0,0))
        h.call('a9clut_hook_power_quiesce');inspect(None)
    print('PASS: identical 12-byte native ST records, distinct model origins; custom ST, FL3, stale job and standby checked.')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('folder',type=Path)
    check(p.parse_args().folder)
