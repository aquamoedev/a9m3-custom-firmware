"""Execute factory CP boot table construction + SOLID RTOS MMU init (loc_6679D8)
+ SOLID_HEAP allocation (sub_66835C), keeping the candidate's real hooks.
Verifies BOTH DRAM mode (0) and OSPI-NOR XIP mode (1):
  - CLUT_RW (0x0010A000..0x00111FFF) maps to PA 0x0010A000 (RW, XN=1)
  - CLUT_RX (0x00112000..0x00127FFF) maps to PA 0x00112000 (mode 0) or
    PA 0xD020A000 (mode 1) (RO, XN=0 EXECUTABLE)
  - SOLID sub_670A08 + loc_6679D8 BOOT mapping + SOLID_HEAP preserve all 30 PTEs!
Bounded flat-memory replay: MMU enable/cache instructions and intermediate
startup functions are not executed. BSS clearing and L1/L2 alias copies are
explicit fixtures; this proves descriptor retention, not a physical boot.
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
POST_MMU_SITE,POST_MMU_NEXT=0x108758,0x10875C
RW,RX=range(0x10a000,0x112000,4096),range(0x112000,0x128000,4096)


def build(image,mode,run_solid=False):
    m=Uc(UC_ARCH_ARM,UC_MODE_ARM);m.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_A15)
    m.mem_map(0x100000,0x3F00000);m.mem_write(VA_BASE,image)
    m.reg_write(A.UC_ARM_REG_SP,0x00109F20)
    m.mem_write(0x3e42000,bytes([mode,0]))
    def word(a):return struct.unpack('<I',m.mem_read(a,4))[0]
    m.emu_start(START,STOP,count=2000000)
    assert m.reg_read(A.UC_ARM_REG_PC)==STOP
    cfg=0x108da0; l1,l2,used=(word(a) for a in (0x108f1c,0x108d98,0x108d9c))
    boot_info=word(cfg+0x16c)+word(cfg+0x170)
    assert (l1,l2,used)==struct.unpack('<3I',m.mem_read(boot_info,12))
    assert 0<used<=word(cfg+0x164)//1024
    # Confirm boot stub did not clobber SLACK (0x00108F20..0x00108FFF)
    assert bytes(m.mem_read(0x108F20,0xE0))==image[0x108F20-VA_BASE:0x109000-VA_BASE]
    def pte_phys(va):
        parent=word(l1+4*(va>>20));assert parent&3==1
        table=parent&~1023;assert l2<=table<l2+1024*used
        return word(table+4*((va>>12)&255))
    l1_snap,l2_snap=bytes(m.mem_read(l1,16384)),bytes(m.mem_read(l2,1024*used))
    def pte_before(va):
        parent=struct.unpack_from('<I',l1_snap,4*(va>>20))[0]
        table=parent&~1023;assert parent&3==1 and l2<=table<l2+1024*used
        return struct.unpack_from('<I',l2_snap,table-l2+4*((va>>12)&255))[0]
    if run_solid:
        # 1. Run a9clut_post_mmu_init @ 0x108758 -> 0x10875C (copies 52 stock Gamma rows!)
        m.emu_start(POST_MMU_SITE,POST_MMU_NEXT,count=500000)
        assert m.reg_read(A.UC_ARM_REG_PC)==POST_MMU_NEXT
        assert m.reg_read(A.UC_ARM_REG_R0)==word(cfg)  # displaced ldr r0, [r4]
        assert word(0x0010A000)==1  # g_a9clut_cp.initialized == 1
        # 2. Fixture the observed BSS range and page-table alias copies;
        # sub_663DD8 and actual address translation are NOT executed here.
        m.mem_write(0x014B1418,b'\x00'*(0x01C3D18C-0x014B1418))
        m.mem_write(0x01C40000,bytes(m.mem_read(l1,0x4000)))
        m.mem_write(0x01C44000,bytes(m.mem_read(l2,0x8000)))
        # 3. Run SOLID loc_6679D8 (sub_670A08 + memory map table 0x0115110C)
        m.reg_write(A.UC_ARM_REG_SP,0x02C00000)
        m.emu_start(0x6679F0,0x668074,count=10000000)
        assert m.reg_read(A.UC_ARM_REG_PC)==0x668074
        # 4. Run SOLID_HEAP allocation sub_66835C(0x03600000, 0x100000)
        m.reg_write(A.UC_ARM_REG_R0,0x03600000);m.reg_write(A.UC_ARM_REG_R1,0x00100000)
        m.reg_write(A.UC_ARM_REG_LR,0x668074)
        m.emu_start(0x66835C,0x668074,count=10000000)
        assert m.reg_read(A.UC_ARM_REG_R0)==0
        def pte_solid(va):
            parent=word(0x01C40000+4*(va>>20));assert parent&3==1
            idx=((parent&~1023)-l2)>>10
            return word(0x01C44000+idx*1024+4*((va>>12)&255))
        return l1,l2,used,l1_snap,l2_snap,pte_before,pte_solid
    return l1,l2,used,l1_snap,l2_snap,pte_before,None


def run(folder):
    stock=STOCK.read_bytes();assert hashlib.sha256(stock).hexdigest()==CP_SHA
    meta=json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))['cpapp'];cand=(folder/'cp/cpapp-b.bin').read_bytes()
    assert hashlib.sha256(cand).hexdigest()==meta['sha256_out']
    assert hashlib.sha256(stock[MAP-VA_BASE:0x108974-VA_BASE]).hexdigest()=='2522172952b49e0f6d6997256ee5cfae8faac27eaa349beb931b331db4502c95'
    assert stock[MAP-VA_BASE:0x108974-VA_BASE]==cand[MAP-VA_BASE:0x108974-VA_BASE]
    for mode in (0,1):
        a=build(stock,mode,run_solid=False);b=build(cand,mode,run_solid=True)
        assert a[:4]==b[:4]
        # Regression control: keep the new early wrapper, revert ONLY the
        # 12-byte SOLID preservation fix. This must reproduce executable RX
        # loss after RTOS initialization, in both boot modes.
        reverted=bytearray(cand)
        for site in (0x670aac,0x670ac0,0x115114c):
            off=site-VA_BASE;reverted[off:off+4]=stock[off:off+4]
        old=build(bytes(reverted),mode,run_solid=True)
        assert all(old[5](va)&1==0 and old[6](va)&1==1 for va in RX)
        print(f'mode={mode}: negative control without SOLID retention makes all 22 RX pages XN=1')
        rw_attr=b[5](0x1374000)&4095;rx_attr=b[5](CONFIG)&4095
        assert (rx_attr&1)==0 and (rw_attr&1)==1  # RX executable (XN=0), RW non-exec (XN=1)
        diffs={i for i,(x,y) in enumerate(zip(struct.iter_unpack('<I',a[4]),struct.iter_unpack('<I',b[4]),strict=True)) if x!=y}
        changed=set()
        rx_pa_base=0xd020a000 if mode else 0x00112000
        for va in (*RW,*RX):
            want_pa=va if va in RW else rx_pa_base+(va-0x112000)
            want_desc=want_pa|(rw_attr if va in RW else rx_attr)
            assert b[5](va)==want_desc, f'pre-SOLID mismatch @ {va:#x}: {b[5](va):#x} != {want_desc:#x}'
            assert b[6](va)==want_desc, f'post-SOLID mismatch @ {va:#x}: {b[6](va):#x} != {want_desc:#x}'
            parent=struct.unpack_from('<I',b[3],4*(va>>20))[0]&~1023
            changed.add((parent-b[1])//4+((va>>12)&255))
        assert diffs==changed and len(diffs)==30 and rw_attr!=rx_attr
        text=b[5](CONFIG)&~4095
        assert text==(0xd0220000 if mode else CONFIG)
        print(f'mode={mode}: PASS! text PA={text:#x}, CLUT_RX PA={rx_pa_base:#x}, ALL 8 RW + 22 RX (XN=0) PTEs retained after SOLID loc_6679D8 + SOLID_HEAP!')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('components',type=Path);run(p.parse_args().components)
