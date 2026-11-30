"""Replay the two style-tag selections from the packaged CP. No image encoder or SD I/O."""
from pathlib import Path
import sys
import struct
import unicorn as uc
from unicorn import arm_const as arm
from factory_capture_publication import BASE, STOCK, STOCK_SHA, sha


def run(component):
    native=STOCK.read_bytes()
    target=component.read_bytes()
    writer=slice(0x259b5c-BASE,0x25a088-BASE)
    assert sha(native)==STOCK_SHA and target[writer]==native[writer]
    m=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
    m.mem_map(BASE,(len(target)+4095)&~4095)
    m.mem_write(BASE,target)
    buf=0x5000000
    m.mem_map(buf,4096)
    inner,sp,dest=buf+0x100,buf+0x800,buf+0x300
    m.mem_write(buf,struct.pack('<I',inner))
    m.mem_write(sp+16,struct.pack('<I',dest))
    writes=[]
    m.hook_add(uc.UC_HOOK_MEM_WRITE,lambda *args:writes.append(args[2]),begin=inner,end=inner+0x40)
    for selector in (0x13,0,*range(0xc0,0xff)):
        m.mem_write(inner+0x3f,bytes([selector]))
        m.reg_write(arm.UC_ARM_REG_R5,buf)
        m.reg_write(arm.UC_ARM_REG_SP,sp)
        m.emu_start(0x259c0f,0x259cb4,count=64)
        assert m.reg_read(arm.UC_ARM_REG_PC)==0x259cb4
        name=bytes(m.mem_read(m.reg_read(arm.UC_ARM_REG_R1),16)).split(b'\0')[0]
        assert (m.reg_read(arm.UC_ARM_REG_R0),m.reg_read(arm.UC_ARM_REG_R2))==(dest,16)
        m.reg_write(arm.UC_ARM_REG_FP,dest)
        m.emu_start(0x259cb9,0x259cde,count=64)
        assert m.reg_read(arm.UC_ARM_REG_PC)==0x259cde
        assert (m.reg_read(arm.UC_ARM_REG_R0),m.reg_read(arm.UC_ARM_REG_R1))==(dest,0xb029)
        found=(name,m.reg_read(arm.UC_ARM_REG_R2))
        assert found==((b'FL2',0x16) if selector==0x13 else (b'Standard',0)),(selector,found)
    assert not writes
    print('Factory metadata writer intact. All 63 private codes and ST select Standard/0; FL2 selects FL2/0x16.')


if __name__=='__main__':
    run(Path(sys.argv[1]))
