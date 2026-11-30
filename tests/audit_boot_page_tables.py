"""Execute factory CP boot table construction, keeping the candidate's real hook.
Stops before enabling the MMU: descriptor observations, not proof of a device boot.
Uses flat simulated RAM and fixes the boot-mode byte; no cache, hardware or NOR I/O.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM
from unicorn import arm_const as A
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE

START,STOP,MAP,CONFIG=0x108398,0x108728,0x108768,0x128000
RW,RX=range(0x10a000,0x110000,4096),range(0x110000,0x128000,4096)


def build(image,mode):
    m=Uc(UC_ARCH_ARM,UC_MODE_ARM);m.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_A15)
    m.mem_map(0x100000,0x2000000);m.mem_write(VA_BASE,image)
    m.mem_map(0x4000000,0x10000);m.reg_write(A.UC_ARM_REG_SP,0x400f000)
    m.mem_map(0x3e42000,4096);m.mem_write(0x3e42000,bytes([mode,0]))
    def word(a):return struct.unpack('<I',m.mem_read(a,4))[0]
    m.emu_start(START,STOP,count=2000000)
    assert m.reg_read(A.UC_ARM_REG_PC)==STOP
    cfg=0x108da0; l1,l2,used=(word(a) for a in (0x108f1c,0x108d98,0x108d9c))
    boot_info=word(cfg+0x16c)+word(cfg+0x170)
    assert (l1,l2,used)==struct.unpack('<3I',m.mem_read(boot_info,12))
    assert 0<used<=word(cfg+0x164)//1024
    def pte(va):
        parent=word(l1+4*(va>>20));assert parent&3==1
        table=parent&~1023;assert l2<=table<l2+1024*used
        return word(table+4*((va>>12)&255))
    return l1,l2,used,bytes(m.mem_read(l1,16384)),bytes(m.mem_read(l2,1024*used)),pte


def run(folder):
    stock=STOCK.read_bytes();assert hashlib.sha256(stock).hexdigest()==CP_SHA
    meta=json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))['cpapp'];cand=(folder/'cp/cpapp-b.bin').read_bytes()
    assert hashlib.sha256(cand).hexdigest()==meta['sha256_out']
    assert hashlib.sha256(stock[MAP-VA_BASE:0x108974-VA_BASE]).hexdigest()=='2522172952b49e0f6d6997256ee5cfae8faac27eaa349beb931b331db4502c95'
    assert stock[MAP-VA_BASE:0x108974-VA_BASE]==cand[MAP-VA_BASE:0x108974-VA_BASE]
    for mode in (0,1):
        a=build(stock,mode);b=build(cand,mode)
        assert a[:4]==b[:4]
        rw_attr=b[5](0x1374000)&4095;rx_attr=b[5](CONFIG)&4095
        diffs={i for i,(x,y) in enumerate(zip(struct.iter_unpack('<I',a[4]),struct.iter_unpack('<I',b[4]),strict=True)) if x!=y}
        changed=set()
        for va in (*RW,*RX):
            desc=b[5](va);assert desc==(va|(rw_attr if va in RW else rx_attr))
            parent=struct.unpack_from('<I',b[3],4*(va>>20))[0]&~1023
            changed.add((parent-b[1])//4+((va>>12)&255))
        assert diffs==changed and len(diffs)==30 and rw_attr!=rx_attr
        # A matching permission bit pattern is not evidence that the loader
        # populated any of these backing pages. In the alternate mode even
        # the beginning of factory text maps differently from identity.
        text=b[5](CONFIG)&~4095
        assert text==(0xd0220000 if mode else CONFIG)
        print(f'mode={mode}: factory text VA {CONFIG:#x} -> PA {text:#x}')
        print(f'mode={mode}: L1/L2 bases {b[0]:#x}/{b[1]:#x}, {b[2]} L2 tables; only 30 entries changed; 6 RW attrs {rw_attr:#x}, 24 RX attrs {rx_attr:#x}; all identity mapped.')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('components',type=Path);run(p.parse_args().components)
