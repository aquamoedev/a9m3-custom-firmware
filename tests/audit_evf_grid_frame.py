"""Replay an uninstalled grid projection beside the exact ordinary Gamma build.

Only this fixture schedules the grid call and supplies its original descriptor.
The adapter obtains the recipe from the CP, not from the test or the menu.
"""
import hashlib
import struct
import sys
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from audit_packaged_evf_preview import run_pair, cp
from factory_evf_grid_transfer import BASE, CODE, LOCK, UNLOCK, SEGMENTS, _real_inputs


class Projection:
    CODE, DATA, TARGET = 0x4300000, 0x4310000, 0x4320000
    def __init__(self, tmp):
        self.tmp, self.index, self.initialized = tmp, 0, False
        original = struct.pack('<405I', *range(405))
        self.expected = (original, *list(_real_inputs()), original)
        self.installed = []

    def setup(self, peer, image):
        m = peer.mu
        bindings = ['a9clut_cp_live_ticket', 'g_a9clut_cp', 'a9clut_cp_bank_endpoint',
                    'a9clut_prepare_live_grid']
        elf = self.tmp/'grid-frame.elf'
        layout=self.tmp/'frame.ld'
        layout.write_text('ENTRY(a9evf_grid_frame_begin)\n'+
            '\n'.join(n+' = '+hex(peer.syms[n])+';' for n in bindings)+
            '\nSECTIONS { .text '+hex(self.CODE)+' : { KEEP(*(.text*)) *(.rodata*) }'
            ' /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }',encoding='ascii')
        obj=self.tmp/'frame.o'
        cp.run_zig(['cc','-target','thumb-freestanding-eabi','-mcpu=cortex_r5','-O2',
                    '-ffreestanding','-fno-builtin','-Wall','-Werror','-I'+str(cp.COMMON),
                    '-c',str(cp.CP_DIR/'evf_grid_frame.c'),'-o',str(obj)])
        cp.run_zig(['cc','-target','arm-freestanding-eabi','-mcpu=cortex_r5',
                    '-nostdlib','-Wl,-T,'+str(layout),'-o',str(elf),str(obj)])
        secs,self.sym=cp.inspect_elf(elf)
        addr,n,data=secs['.text']
        assert addr==self.CODE and n<=4096
        m.mem_map(addr,4096); m.mem_write(addr,data)
        m.mem_map(self.DATA,0x3000); m.mem_map(self.TARGET,0xe000)
        self.ctx=self.DATA+0x1000
        self.original=self.DATA+0x2000
        self.desc=self.DATA+0x700
        self.work=self.DATA+0x20
        self.frame=self.DATA
        m.mem_write(self.ctx+0x184,struct.pack('<I',self.TARGET))
        self.stock_desc=bytes(range(20))+struct.pack('<IB3s',self.original,1,b'XYZ')
        m.mem_write(self.desc,self.stock_desc)
        m.mem_write(self.original,self.expected[0])
        for (lo,hi), digest in CODE.items():
            raw=image[lo-BASE:hi-BASE]
            assert hashlib.sha256(raw).hexdigest()==digest
            for p in range(lo&~4095,hi,4096):
                if not any(a<=p<=b for a,b,_ in m.mem_regions()): m.mem_map(p,4096)
            m.mem_write(lo,raw)
        for p in (LOCK, UNLOCK):
            page=p&~4095
            if not any(a<=page<=b for a,b,_ in m.mem_regions()): m.mem_map(page,4096)
            m.mem_write(p,bytes.fromhex('1eff2fe1'))
        self.initialized=True

    def project(self,p):
        return p.call(self.sym['a9evf_grid_frame_project'],self.frame,self.desc,self.work)

    def before(self,p,image):
        if not self.initialized: self.setup(p,image)
        assert self.project(p)==self.desc  # last frame cannot follow the switch
        expected=self.index in (1,2)
        assert bool(p.call(self.sym['a9evf_grid_frame_begin'],self.frame))==expected
        assert self.project(p)==self.desc  # current Gamma has not published yet

    def after(self,p):
        m=p.mu
        want=self.expected[self.index]
        recipe=self.index in (1,2)
        m.mem_write(self.desc+0x18,b'\0')
        assert self.project(p)==self.desc
        m.mem_write(self.desc+0x18,b'\1')
        selected=self.project(p)
        assert selected==(self.work+1620 if recipe else self.desc)
        expected=bytearray(self.stock_desc)
        if recipe: struct.pack_into('<I',expected,20,self.work)
        assert m.mem_read(selected,28)==expected and m.mem_read(self.desc,28)==self.stock_desc
        p.call(0x48481c,self.ctx,self.ctx+0x800,self.ctx+0xa00,selected,stack_words=(0,0))
        actual=b''.join(m.mem_read(self.TARGET+a,4*n) for a,n in SEGMENTS)
        assert actual==want
        self.installed.append(hashlib.sha256(actual).hexdigest())
        self.index+=1


if __name__=='__main__':
    with ExitStack() as stack:
        probe=Projection(Path(stack.enter_context(TemporaryDirectory())))
        run_pair(Path(sys.argv[1]),stack,grid_observer=probe)
        assert probe.index==4 and len(set(probe.installed))==3
        print('Off / ACROS / Velvia / Off, native enabled descriptor:',*probe.installed)
