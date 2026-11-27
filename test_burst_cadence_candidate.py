"""ILCE-9M3 4.00: offline differential test. Never opens a device or emits a flash image."""
from pathlib import Path
from hashlib import sha256
from struct import pack, unpack_from
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

ROOT = Path(__file__).resolve().parent
BASE, PART, SIZE = 0x108000, 0x238000, 20872312
SITES = (0x554f9c, 0x554fb6, 0x554fd0, 0x554fea)
RATES = (5, 10, 15, 20, 30, 60, 120)

def inputs():
    image = (ROOT/'output/live-backup/nflasha8_live.bin').read_bytes()
    official = (ROOT.parent/'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin').read_bytes()
    assert sha256(image).hexdigest() == '3ca245920c003321b41e3615e8e48e75c2456a48ddc62d33999a332232c1b00a'
    assert sha256(official).hexdigest() == '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
    live = image[PART:PART+SIZE]
    candidate = bytearray(live)
    for va, old, new in zip(SITES, (0x48,0x3b,0x2e,0x21), (0x42,0x35,0x28,0x1b)):
        off = va-BASE
        assert live[off:off+2] == bytes((old,0xe7)) and official[off:off+2] == bytes((new,0xe7))
        candidate[off] = new
    assert [BASE+i for i,(x,y) in enumerate(zip(live,candidate)) if x!=y] == list(SITES)
    return live, bytes(candidate)

def run(blob):
    u=Uc(UC_ARCH_ARM,UC_MODE_THUMB); u.mem_map(0x100000,0x1d00000); u.mem_write(BASE,blob)
    a=0x1ca0000
    def word(addr,value): u.mem_write(addr,pack('<I',value))
    word(a,1); word(a+4,1); u.mem_write(0x1b030b7,b'\0')
    # One synthetic row; table selection and the four fps fields are independent.
    for table in (0x13c1240,0x13c1260,0x13c1280,0x13c12a0):
        dst=unpack_from('<I',blob,table-BASE)[0]; u.mem_write(dst,pack('<H',66))
    out={}
    for mode,field in enumerate((24,28,32,20)):
        word(a+16,mode)
        for flag in (0,1):
            u.mem_write(a+9,bytes([flag]))
            for rate in RATES:
                for k in (12,20,24,28,32): word(a+k,0)
                word(a+12,rate); word(a+field,rate)
                u.reg_write(UC_ARM_REG_R0,a);u.reg_write(UC_ARM_REG_SP,0x1cd0000);u.reg_write(UC_ARM_REG_LR,0x100001)
                u.emu_start(0x554d55,0x100000,count=500)
                assert u.reg_read(UC_ARM_REG_PC)==0x100000
                out[mode,flag,rate]=u.reg_read(UC_ARM_REG_R0)
    return out

def test_candidate():
    live,candidate=inputs(); before,after=run(live),run(candidate)
    for (mode,flag,rate),result in after.items():
        assert result==1000//rate,(mode,flag,rate,result)
        assert before[mode,flag,rate]==(1000//rate if flag else 66)
    print(f'{len(after)} paired cases passed; live 4-byte delta; no device access')

if __name__=='__main__': test_candidate()
