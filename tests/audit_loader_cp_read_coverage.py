"""Observe the two 0750 CP read requests using an existing archived EXBL header.
Hardware-read boundary is a recorder, not an actual NOR access or DMA. No writes
outside emulated RAM. No implication that this table/branch ran on a real boot.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE

ROOT=Path(__file__).resolve().parents[2]
LOADER=ROOT/'unpacked/a9m3_fw/firmware.tar_unpacked/0750_nor_loader/loader_nor.tar_unpacked/loader_nor.bin'
ARCHIVE=ROOT/'a9m3-unbrick/backups/nor_full_64M.bin'
HEADER=0xfe040000
CTX,STACK,END=0x40000,0x48000,0x40100
REG=[a.UC_ARM64_REG_X0,a.UC_ARM64_REG_X1,a.UC_ARM64_REG_X2]

def run(folder):
    image=LOADER.read_bytes();assert hashlib.sha256(image).hexdigest()=='5887ce4e6ca5fe1acdf6b675457f70e9798c61686f1d62c95190158855c96b22'
    with ARCHIVE.open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()=='3ac7499345e2e292a25bc14967ba2f25fc62e24da29c75861034b467eb43c642'
        f.seek(0);header=f.read(2048);assert header[:4]==b'EXBL'
        sector,count,attr,_,base=struct.unpack_from('<5I',header,0x140)
        f.seek(sector*512);payload=f.read(count*512)
    stock=STOCK.read_bytes();normalized=bytearray(payload);normalized[::2],normalized[1::2]=payload[1::2],payload[::2]
    assert hashlib.sha256(stock).hexdigest()==CP_SHA and normalized[:len(stock)]==stock
    assert base==VA_BASE and count==(len(stock)+511)//512 and attr==1
    m=Uc(UC_ARCH_ARM64,UC_MODE_ARM);m.mem_map(0,0x18000);m.mem_write(0,image)
    m.mem_map(HEADER,4096);m.mem_write(HEADER,header);m.mem_map(CTX,0x10000)
    calls=[];reads=[]
    def observe(vm,pc,n,user):
        if pc in (0xdb80,0xdba8,0xdb58,0xdb14):
            assert vm.reg_read(REG[0])==5;reads.append(pc);return
        if pc==0x69d8:calls.append(tuple(vm.reg_read(r) for r in REG))
        elif pc not in (0xd9a4,0xb50c):return
        vm.reg_write(REG[0],0);vm.reg_write(a.UC_ARM64_REG_PC,vm.reg_read(a.UC_ARM64_REG_X30))
    for pc in (0x69d8,0xd9a4,0xb50c,0xdb80,0xdba8,0xdb58,0xdb14):m.hook_add(UC_HOOK_CODE,observe,begin=pc,end=pc)
    def invoke(pc):
        m.reg_write(REG[0],CTX);m.reg_write(a.UC_ARM64_REG_SP,STACK);m.reg_write(a.UC_ARM64_REG_X30,END)
        m.emu_start(pc,END,count=400);assert m.reg_read(a.UC_ARM64_REG_PC)==END and m.reg_read(a.UC_ARM64_REG_SP)==STACK
        assert m.reg_read(REG[0])==0 and bytes(m.mem_read(CTX+0x1b8,4))==bytes(4)
    invoke(0x9a54);invoke(0x99e8)
    split=0x500000;expected=[(base,sector*512,split),(base+split,sector*512+split,count*512-split)]
    assert calls==expected and reads==[0xdb80,0xdb58,0xdb14,0xdb80,0xdba8,0xdb58,0xdb14]
    for flag,mode in ((4,0),(0,2)):
        m.mem_write(CTX+0x238,bytes([flag]));m.mem_write(CTX+0x1f5,bytes([mode]));calls.clear();reads.clear()
        invoke(0x9a54);invoke(0x99e8);assert not calls and not reads
    candidate=(folder/'cp/cpapp-b.bin').read_bytes();meta=json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))['cpapp']
    assert len(candidate)==len(stock) and hashlib.sha256(candidate).hexdigest()==meta['sha256_out']
    diffs=[i for i,(x,y) in enumerate(zip(stock,candidate,strict=True)) if x!=y];assert diffs
    for i in diffs: assert sum(dst<=base+i<dst+n for dst,src,n in expected)==1
    for key in ('clut_rx_va','clut_slack_va'):
        pos=int(meta[key],16);size=meta[key.replace('va','bytes')];assert any(dst<=pos and pos+size<=dst+n for dst,_,n in expected)
    print('item 5:',sector,count,hex(base),'sector rounding:',len(payload)-len(stock))
    print('requested (RAM, NOR, length):',[[hex(v) for v in row] for row in expected]);print('both bypass controls: no read; candidate changed bytes within requested ranges:',[sum((i<split)==first for i in diffs) for first in (True,False)])

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('components',type=Path);run(p.parse_args().components)
