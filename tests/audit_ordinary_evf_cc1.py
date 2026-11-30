"""Replay the regular EVF CC1 wrapper's main-table call on a packaged pair.

The fixture supplies a neutral context, including the ordinary selector's
mode zero. It does not infer the mode from the AP's choice of a library slot.
"""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
import sys

from unicorn import UC_HOOK_CODE, arm_const as arm

from audit_evf_matrix_family import map_range
from factory_evf_matrix_codec import ROOT, look_v2
from factory_live_origin_receive import LiveOriginReceiver
from factory_sr2_cc1_fields import BANK, checked
from factory_still_color_base import CN2_SHA256, CP_VA_BASE, TEMPLATE
from test_evf_selected_gamma import APWithCP, ap, cp, component_modules
from test_packaged_live_adjustments import attach_live


def run(folder):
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
    # The native reader expands B,dA1,dA2 to three absolute endpoints.
    def expand(rows):
        b,a,c = rows
        return (*b,*(x+y for x,y in zip(b,a,strict=True)),*(x+y for x,y in zip(b,c,strict=True)))
    factory = unpack('<24h',cn2[0x1cefe4:0x1cefe4+48])
    expected = expand([factory[i:i+8] for i in (0,8,16)])
    with attach_live(host,folder) as tx:
        for slot in (None,0,1,None):
            if slot is None:
                assert host.request(ap.REQ_OFF)==0
            else:
                assert host.request(ap.REQ_PREVIEW,slot)==0
            assert bool(rx.receive(tx.send_style())) == (slot is not None)
            if slot is not None:
                sel=peer.SCRATCH+0x4500
                assert peer.call(peer.syms['a9clut_cp_read_applied_look'],sel)
                assert unpack('<I',mu.mem_read(sel+48,4))[0]==slot
            for reg,val in ((arm.UC_ARM_REG_SP,sp),(arm.UC_ARM_REG_R0,0),
                            (arm.UC_ARM_REG_R1,0),(arm.UC_ARM_REG_R2,0),(arm.UC_ARM_REG_R3,out)):
                mu.reg_write(reg,val)
            mu.mem_write(sp,pack('<II',ctx,d))
            mu.mem_write(out-4,b'\xa5'*24)
            trace.clear()
            mu.emu_start(0x246FC7,0x246FCA,count=8192)
            assert mu.reg_read(arm.UC_ARM_REG_PC)==0x246FCA and mu.reg_read(arm.UC_ARM_REG_SP)==sp
            buf=bytes(mu.mem_read(out-4,24))
            assert buf[:4]==buf[-4:]==b'\xa5'*4
            assert len(trace)==1
            actual=unpack('<24h',trace[0])
            assert actual==expected, (actual,expected)
            assert unpack('<8h',buf[4:-4])==expected[:8], (unpack('<8h',buf[4:-4]),expected[:8])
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
            if slot is not None:
                assert actual != expand(live[slot])
            print(f'slot={slot} ordinary mode=0 CC1 {sha256(trace[0]).hexdigest()}; mixed={unpack("<8h",buf[4:-4])}')


if __name__=='__main__':
    run(Path(sys.argv[1]))
