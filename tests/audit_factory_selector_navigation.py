"""Exercise the factory ILCE-9M3 4.00 C6 OK/MENU table and native return helper.
No private firmware or device. Fabricated model values, router and return sink;
only the dispatcher, table lookup, handler branches and back helper are native.
"""
import hashlib
import struct
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm64_const as A
from factory_still_batch_receive import ROOT

STOCK=ROOT.parent/'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so'
SHA='81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d'
DISPATCH, OK, MENU, BACK=0x1b3d2f4,0x2267fd4,0x226808c,0x2267f6c
RAM=0x71000000
CTRL,ROUTER,VT,CALLBACK,RET,OPT,FLAG=(RAM+x for x in (0,0x400,0x500,0x600,0x800,0x900,0xa00))

def run(key,model,flag):
    m=Uc(UC_ARCH_ARM64,UC_MODE_ARM);pages=set()
    with STOCK.open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()==SHA
        f.seek(0); elf=ELFFile(f)
        for va in (DISPATCH,0x1bfe6f8,0x54d17f0,0x54b52f0,0x37d22f0,0x5228100,OK,MENU,BACK):
            base=va&~4095
            if base in pages:continue
            off,=elf.address_offsets(base,4096); f.seek(off); m.mem_map(base,4096);m.mem_write(base,f.read(4096));pages.add(base)
    m.mem_map(RAM,0x4000)
    def q(addr,val): m.mem_write(addr,struct.pack('<Q',val))
    q(CTRL+0x170,ROUTER);q(ROUTER,VT);q(VT+32,CALLBACK);q(OPT,0x1426);q(FLAG,flag)
    # No effects are inferred for calls substituted here. In particular the
    # native model operation must not be replayed just to dismiss a LUT page.
    stubs={0x2d50cbc:0,0x2d508c8:0,0x2267dac:OPT,0x1c99cb0:model,0x1c99d40:0,
           0x286caf4:FLAG,0x2267e14:0,0x254f05c:0,CALLBACK:0}
    for va in stubs:
        page=va&~4095
        if page not in pages and not RAM<=page<RAM+0x4000:m.mem_map(page,4096);pages.add(page)
    seen=[]; get=m.reg_read
    def trace(mu,pc,size,user):
        if pc in (OK,MENU,BACK): seen.append(pc)
        if pc not in stubs:return
        seen.append(pc)
        if pc==CALLBACK:assert (get(A.UC_ARM64_REG_X0),get(A.UC_ARM64_REG_X1))==(ROUTER,CTRL+0x168)
        if pc==0x1c99d40:assert get(A.UC_ARM64_REG_X0)==0x1426
        if pc==0x2267e14:assert struct.unpack('<I',mu.mem_read(get(A.UC_ARM64_REG_X1),4))[0]==0x32d
        mu.reg_write(A.UC_ARM64_REG_X0,stubs[pc]);mu.reg_write(A.UC_ARM64_REG_PC,get(A.UC_ARM64_REG_X30))
    m.hook_add(UC_HOOK_CODE,trace)
    for r,v in ((A.UC_ARM64_REG_X0,CTRL),(A.UC_ARM64_REG_X1,RAM+0x1000),(A.UC_ARM64_REG_X2,key),
                (A.UC_ARM64_REG_SP,RAM+0x3ff0),(A.UC_ARM64_REG_X30,RET)):m.reg_write(r,v)
    from unicorn import UC_HOOK_MEM_INVALID
    def invalid(mu,access,address,size,value,user):
        print(f'unmapped at {get(A.UC_ARM64_REG_PC):#x}: {address:#x}',flush=True)
        return False
    m.hook_add(UC_HOOK_MEM_INVALID,invalid)
    m.emu_start(DISPATCH,RET,count=500)
    assert get(A.UC_ARM64_REG_PC)==RET and get(A.UC_ARM64_REG_SP)==RAM+0x3ff0 and get(A.UC_ARM64_REG_X0)==1
    significant=[pc for pc in seen if pc in (OK,MENU,BACK,CALLBACK,0x254f05c,0x2267e14,0x1c99d40)]
    expected=([MENU,0x254f05c,BACK,CALLBACK] if key==0x0201000f else [OK,0x1c99d40] if model else
              [OK,0x2267e14] if flag else [OK,BACK,CALLBACK])
    assert significant==expected,(significant,expected)
    print(hex(key),model,flag, ' -> '.join(hex(pc) for pc in significant))

if __name__=='__main__':
    for test in [(0x0201000c,0,0),(0x0201000c,0,1),(0x0201000c,1,0),(0x0201000f,0,0)]: run(*test)
