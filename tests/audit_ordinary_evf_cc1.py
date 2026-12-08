"""Replay the regular EVF CC1 wrapper's main-table call on a packaged pair.

The fixture supplies a neutral context, including the ordinary selector's
mode zero. It does not infer the mode from the AP's choice of a library slot.
"""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from tempfile import TemporaryDirectory

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, arm_const as arm

from audit_evf_matrix_family import map_range, attach_probe
from factory_evf_matrix_codec import ROOT, look_v2
from factory_live_origin_receive import LiveOriginReceiver
from factory_sr2_cc1_fields import BANK, checked
from factory_still_color_base import CN2_SHA256, CP_VA_BASE, TEMPLATE
from test_evf_selected_gamma import APWithCP, ap, cp, component_modules
from test_packaged_live_adjustments import attach_live


def run(folder, project=False):
    cc, aa = component_modules(folder)
    files = {f'{i}.json': (ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes()
             for i, name in enumerate(('acros', 'velvia'))}
    live = [look_v2.parse(raw)['parameters']['live']['coefficients']['values'] for raw in files.values()]
    assert live[0] != live[1]
    peer = cp.CpUnicornHarness(*cc)
    host = APWithCP(*aa, 0x10000000, files)
    host.peer = peer
    peer.call(peer.syms['a9clut_cp_boot_init'])
    assert host.request(ap.REQ_SCAN) == 0
    for i in range(2):
        assert host.request(ap.REQ_IMPORT,i,i) == 0
    mu = peer.mu
    image = (folder/'cp/cpapp-b.bin').read_bytes()
    rx = LiveOriginReceiver(peer, image)
    cn2 = checked(TEMPLATE, CN2_SHA256)
    for va, off, size in ((0x0182F150,0x1CCB90,0x1200), (BANK,0x1CDD94,0x2000),
                          (0x01B4F07E,0x1CFD98,0x300), (0x01832350,0x1D1CB4,0x400)):
        map_range(mu,va,size)
        mu.mem_write(va,cn2[off:off+size])
    for addr in (0x7AB8BC,0x7AB992):
        del peer.stubs[addr]
    for lo, hi in ((0x246FC6,0x246FCA), (0x247C5C,0x247CA6), (0x7A8AAE,0x7A8F16), (0x7A9042,0x7A9100),
                   (0x7AB8B4,0x7ABA1A), (0x7ACAFE,0x7ACD00)):
        mu.mem_write(lo,image[lo-CP_VA_BASE:hi-CP_VA_BASE])
        mu.ctl_remove_cache(lo,hi)
    ctx, sp = peer.SCRATCH+0x5100, peer.STACK_TOP-0x800
    out = sp+0x30  # outer caller's eight halfwords
    mu.mem_write(ctx,pack('<III',ctx+0x100,ctx+0x500,ctx+0x900))
    d, p = ctx+0xb00, 0x212a2c0
    map_range(mu,p,0x100)
    map_range(mu,0x1b7fc77,1)
    mu.mem_write(0x1b7fc77,b'\0')
    mu.mem_write(d,pack('<III',ctx+0xc00,0,p))
    mu.mem_write(ctx+0xc00,pack('<I',ctx+0xd00))
    # Supply neutral weighting inputs, retaining the real CN2 main table.
    mu.mem_write(0x182f150,bytes(0x632))
    mu.mem_write(0x1b4f07e+0x30,bytes(8))
    trace=[]
    def main_return(uc,pc,size,data):
        trace.append(bytes(uc.mem_read(uc.reg_read(arm.UC_ARM_REG_SP)+0x30,48)))
    mu.hook_add(UC_HOOK_CODE,main_return,begin=0x7a8ace,end=0x7a8ace)
    reads,delta_ptr,deltas=[],[],[]
    def row_read(uc,access,addr,size,value,data):
        reads.append((addr,size))
    def delta_enter(uc,pc,size,data):
        delta_ptr.append(uc.reg_read(arm.UC_ARM_REG_R0))
    def delta_return(uc,pc,size,data):
        deltas.append(bytes(uc.mem_read(delta_ptr[-1],16)))
    row=BANK+0x1250
    mu.hook_add(UC_HOOK_MEM_READ,row_read,begin=row,end=row+47)
    mu.hook_add(UC_HOOK_CODE,delta_enter,begin=0x7ab992,end=0x7ab992)
    mu.hook_add(UC_HOOK_CODE,delta_return,begin=0x7ab8e0,end=0x7ab8e0)
    # The native reader expands B,dA1,dA2 to three absolute endpoints.
    def expand(rows):
        b,a,c = rows
        return (*b,*(x+y for x,y in zip(b,a,strict=True)),*(x+y for x,y in zip(b,c,strict=True)))
    factory = unpack('<24h',cn2[0x1cefe4:0x1cefe4+48])
    expected = expand([factory[i:i+8] for i in (0,8,16)])
    cases=[(None,0),(0,100),(1,100),(None,0)]
    if project:
        cases=[(None,0)]+[(i,s) for i in (0,1) for s in range(10,101,10)]+[(None,0)]
    with TemporaryDirectory() as tmp, attach_live(host,folder) as tx:
        if project: syms=attach_probe(peer,Path(tmp),cc1=True)
        for slot,strength in cases:
            if slot is None:
                assert host.request(ap.REQ_OFF)==0
            else:
                settings=host.scratch+0x2100
                host.mu.mem_write(settings,pack('<8hHH',*([0]*8),strength,0))
                assert host.request(ap.REQ_PREVIEW,slot,settings=settings)==0
            assert bool(rx.receive(tx.send_style())) == (slot is not None)
            ticket=peer.call(peer.syms['a9clut_cp_live_ticket'])
            if slot is not None:
                sel=peer.SCRATCH+0x4500
                assert peer.call(peer.syms['a9clut_cp_read_applied_look'],sel)
                assert unpack('<I',mu.mem_read(sel+48,4))[0]==slot
            for reg,val in ((arm.UC_ARM_REG_SP,sp),(arm.UC_ARM_REG_R0,0),
                            (arm.UC_ARM_REG_R1,0),(arm.UC_ARM_REG_R2,0),(arm.UC_ARM_REG_R3,out)):
                mu.reg_write(reg,val)
            mu.mem_write(sp,pack('<II',ctx,d))
            mu.mem_write(out-4,b'\xa5'*24)
            for observed in (trace,reads,delta_ptr,deltas): observed.clear()
            mu.emu_start(0x246FC7,0x7a8ace,count=8192)
            assert mu.reg_read(arm.UC_ARM_REG_PC)==0x7a8ace
            assert all((row+i*2,2) in reads for i in range(24)) and len(deltas)==1
            want=expected
            if project:
                inner_sp=mu.reg_read(arm.UC_ARM_REG_SP)
                assert inner_sp==sp-0x88 and bytes(mu.mem_read(inner_sp+0x30,48))==pack('<24h',*expected)
                saved=mu.context_save()
                arg=ctx+0x1900
                mu.mem_write(arg,deltas[0])
                try:
                    if slot==0 and strength==100:
                        for address,bad in ((inner_sp+0x84,pack('<I',0x246db5)),(0x1b7fc77,b'\1'),
                                            (p+1,b'\x31'),(arg,pack('<h',123))):
                            before=bytes(mu.mem_read(address,len(bad)))
                            mu.mem_write(address,bad)
                            assert not peer.call(syms['a9evf_cc1_project'],inner_sp,ticket,row,arg,sp_offset=0x2800)
                            assert bytes(mu.mem_read(inner_sp+0x30,48))==pack('<24h',*expected)
                            mu.mem_write(address,before)
                    got=peer.call(syms['a9evf_cc1_project'],inner_sp,ticket,row,arg,sp_offset=0x2800)
                    assert got==(slot is not None)
                finally:
                    mu.context_restore(saved)
                if slot is not None:
                    def blend(b,a):
                        v=b*(100-strength)+a*strength
                        return (1 if v>=0 else -1)*((abs(v)+50)//100)
                    want=expand([[blend(factory[g*8+i],a) for i,a in enumerate(group)]
                                 for g,group in enumerate(live[slot])])
            mu.emu_start(0x7a8acf,0x246FCA,count=8192)
            assert mu.reg_read(arm.UC_ARM_REG_PC)==0x246FCA and mu.reg_read(arm.UC_ARM_REG_SP)==sp
            buf=bytes(mu.mem_read(out-4,24))
            assert buf[:4]==buf[-4:]==b'\xa5'*4
            assert len(trace)==1
            actual=unpack('<24h',trace[0])
            assert actual==want, (actual,want)
            assert unpack('<8h',buf[4:-4])==want[:8], (unpack('<8h',buf[4:-4]),want[:8])
            # Separate native writeback slice; intervening correction branches
            # are not executed. The wrapper's stack/output is retained in situ.
            for skip in (1,0):
                mu.mem_write(ctx+0x100+0x50,bytes([skip]))
                mu.mem_write(p+0x40,b'\xa5'*20)
                mu.reg_write(arm.UC_ARM_REG_R10,d)
                mu.reg_write(arm.UC_ARM_REG_R12,ctx+0x100)
                mu.emu_start(0x247c5d,0x247ca6,count=64)
                assert mu.reg_read(arm.UC_ARM_REG_PC)==0x247ca6
                assert bytes(mu.mem_read(p+0x40,20))==b'\xa5'*2+(b'\xa5'*16 if skip else buf[4:-4])+b'\xa5'*2
            if slot is not None and not project:
                assert actual != expand(live[slot])
            print(f'slot={slot} strength={strength} ordinary mode=0 CC1 {sha256(trace[0]).hexdigest()}; mixed={unpack("<8h",buf[4:-4])}')


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    parser.add_argument('--project',action='store_true',help='attach the uninstalled CC1 adapter at main-table return')
    args=parser.parse_args()
    run(args.folder,args.project)
