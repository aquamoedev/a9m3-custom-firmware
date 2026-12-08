"""AArch64 LUT import confirmation with the original 4.00 selected-row getter.
Seed file-list state; no SD I/O, native event producer or camera UI is run.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import tempfile
from elftools.elf.elffile import ELFFile
from audit_build_id_osal_headers import file_bytes
from test_evf_selected_gamma import ap,component_modules


def run(modules,so,legacy):
    h=ap.ApUnicornHarness(*modules,0x10000000,{})
    m=h.mu;cell=h.bias+0x7bf34c8
    def map_at(addr):
        if not any(lo<=addr<=hi for lo,hi,_ in m.mem_regions()):m.mem_map(addr&~4095,4096)
    with so.open('rb') as f:
        elf=ELFFile(f)
        for va,n,sha in ((0x23e5aa8,24,'6e1720e4b9bb9daba06e7c86581dfbd6820158bea86607197e953bf17b55795e'),(0x286c8ec,20,'5bdbfa0104d28bbf52c0872568aa91e7ba9ab80a9564caaebea8edfd64b544e8')):
            data=file_bytes(f,elf,va,n);assert hashlib.sha256(data).hexdigest()==sha;map_at(h.bias+va);m.mem_write(h.bias+va,data)
    map_at(cell);assert h.call('clut_0004_selected_row')==cell
    ui=h.call('a9clut_ui_get_state');ctrl=h.scratch+0x30000;router=ctrl+0x200;vt=router+0x40;stub=vt+0x100
    m.mem_write(ctrl+0x170,struct.pack('<Q',router));m.mem_write(router,struct.pack('<Q',vt));m.mem_write(vt,struct.pack('<Q',stub));m.mem_write(stub,bytes.fromhex('c0035fd6'))
    routes=[]
    def nav(vm,*_):
        assert vm.reg_read(ap.A64.UC_ARM64_REG_X0)==router and vm.reg_read(ap.A64.UC_ARM64_REG_X1)==ctrl+0x168
        routes.append(struct.unpack('<I',vm.mem_read(vm.reg_read(ap.A64.UC_ARM64_REG_X2),4))[0])
    m.hook_add(ap.uc.UC_HOOK_CODE,nav,begin=stub,end=stub)
    for count,row in ((0,0),(2,2),(2,0xffffffff),(2,0),(2,1),(256,255)):
        routes.clear();m.mem_write(ui,struct.pack('<II',7,0x154));m.mem_write(ui+92,struct.pack('<III',9,count,0));m.mem_write(cell,struct.pack('<I',row));before=bytes(m.mem_read(ui,128))
        assert h.call('a9clut_hook_file_confirm',ctrl,0)==1
        mode,scene=struct.unpack('<II',m.mem_read(ui,8));selected,=struct.unpack('<I',m.mem_read(ui+92,4))
        if row<count or (legacy and count):assert (mode,scene,selected,routes)==(8,0x15d,row if row<count else 0,[0x15d]),(row,mode,scene,selected,routes)
        else: assert not routes and bytes(m.mem_read(ui,128))==before,(row,mode,scene,selected,routes)
        assert not h.registered_jobs and not h.internal_fs
    print('PASS:', 'archived invalid row proposed file 0' if legacy else 'invalid rows stayed on picker; valid 0, 1, 255 each routed once with their actual ordinal')

if __name__=='__main__':
    ps=argparse.ArgumentParser(description=__doc__);ps.add_argument('components',type=Path);args=ps.parse_args();so=args.components/'lib/appFw.so'
    _,old=component_modules(args.components);run(old,so,True)
    with tempfile.TemporaryDirectory() as d:run(ap.parse_ap_elf(ap.build_ap_m3_elf(Path(d))),so,False)
