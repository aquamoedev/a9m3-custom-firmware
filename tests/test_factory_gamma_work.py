"""Replay two Sol/IDA-verified 4.00 Gamma instruction slices in RAM.

No firmware writes, private config enumerations or changes to stock code. For
authored data the caller supplies an ordinary seven-column table in test RAM.
This tests the native lookup and direct-work branch, not camera task binding,
subsequent cache overrides, contrast processing, or downstream pixels.
"""
import hashlib
import json
import struct
import tempfile
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm

from test_photo_look_apply import APWithCP, ap, cp

ROOT = Path(__file__).resolve().parents[1]
STOCK = ROOT.parent/'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin'
STOCK_SHA = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
BASE, TABLE, STOCK_P = 0x108000, 0x13b94a8, 0x109eee4
PAGES = 0x1000


class FactoryWork:
    STACK, CFG, TEST_TABLE = 0x4100000, 0x4200000, 0x4300000
    LV = (0x205a1a0,0x205ac34)
    PHOTO = 0x4400100  # separate caller-owned work object

    def __init__(self):
        self.mu = uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM)
        self.mu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        with STOCK.open('rb') as f:
            assert hashlib.file_digest(f,'sha256').hexdigest() == STOCK_SHA
            # Only the identified stock code/constants and one stock table
            # entry/control record are loaded. Lock them against writes.
            for va,size,x in [(0x482000,2*PAGES,True),(TABLE & -PAGES,PAGES,False),
                              (STOCK_P & -PAGES,2*PAGES,False)]:
                self.mu.mem_map(va,size)
                f.seek(va-BASE)
                self.mu.mem_write(va,f.read(size))
                self.mu.mem_protect(va,size,uc.UC_PROT_READ | (uc.UC_PROT_EXEC if x else 0))
        for va,size in [(self.STACK,2*PAGES),(self.CFG,PAGES),(self.TEST_TABLE,PAGES),
                        (self.LV[0] & -PAGES,2*PAGES),(self.PHOTO & -PAGES,PAGES)]:
            self.mu.mem_map(va,size,uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        self.loaded = set()
        def audited_pc(mu, pc, size, _):
            if not (0x482f60 <= pc <= 0x482f74 or 0x483262 <= pc <= 0x48337c):
                raise AssertionError(f'left audited direct path at {pc:#x}')
        self.mu.hook_add(uc.UC_HOOK_CODE,audited_pc)

    def read_u32(self, addr):
        return int.from_bytes(self.mu.mem_read(addr,4),'little')

    def word(self, addr, value):
        self.mu.mem_write(addr,struct.pack('<I',value))

    def import_record(self, addr, record):
        assert len(record) == 576
        for page in range(addr & -PAGES, ((addr+575) & -PAGES)+PAGES, PAGES):
            if page not in self.loaded:
                self.mu.mem_map(page,PAGES,uc.UC_PROT_READ | uc.UC_PROT_WRITE)
                self.loaded.add(page)
        self.mu.mem_write(addr,record)

    def run(self, table, col, work, record_addr, y, div):
        mu, sp = self.mu, self.STACK+0x800
        wreg = mu.reg_write
        mu.mem_write(sp,bytes(0x70))
        mu.mem_write(work-4,b'LEFT'+bytes(0x47c)+b'RGHT')
        # Native primary row 0, independent companion row 18 and a valid ISO
        # table column. As on the verified direct branch the cfg flag is set.
        self.word(work+0x14,18)
        mu.mem_write(work+0x18,bytes([col]))
        mu.mem_write(self.CFG+0x3c,b'\x01')
        wreg(arm.UC_ARM_REG_SP,sp); wreg(arm.UC_ARM_REG_R3,work); wreg(arm.UC_ARM_REG_R11,table)
        mu.emu_start(0x482f61,0x482fbe,count=32)
        assert mu.reg_read(arm.UC_ARM_REG_PC) == 0x482fbe
        assert mu.reg_read(arm.UC_ARM_REG_R6) == self.read_u32(sp+0x20) == record_addr
        # At the second entry the non-null lookup and direct-copy branch have
        # retained the same record. Do not pretend we ran the intervening code.
        self.word(sp+0x1c,record_addr); self.word(sp+0x24,work); self.word(sp+8,self.CFG)
        wreg(arm.UC_ARM_REG_R8,0); wreg(arm.UC_ARM_REG_R9,sp+0x40); wreg(arm.UC_ARM_REG_R6,sp+0x28)
        mu.emu_start(0x483263,0x48365c,count=12000)
        assert mu.reg_read(arm.UC_ARM_REG_PC) == 0x48365c
        assert self.read_u32(work+0x10) == 0 and self.read_u32(work+0x14) == 18
        assert bytes(mu.mem_read(work+0x28,516)) == struct.pack('<129I',*ap.m1.native_codec.gamma_x(list(div)))
        assert bytes(mu.mem_read(work+0x22c,48)) == struct.pack('<12I',*div)
        assert bytes(mu.mem_read(work+0x25c,516)) == y
        assert bytes(mu.mem_read(work-4,4)) == b'LEFT' and bytes(mu.mem_read(work+0x47c,4)) == b'RGHT'


def main():
    vm=FactoryWork()
    # Independent, previously recorded stock 0/6 control.
    curves=json.loads((ROOT/'docs/cn2-mode0-color-candidates.json').read_text(encoding='utf-8'))['gamma']
    stock=next(v for v in curves if (v['row'],v['column'])==(0,6))
    vm.run(TABLE,6,vm.LV[0],STOCK_P,struct.pack('<129I',*stock['y']),stock['divisions'])
    print('[PASS] Native nonempty lookup and direct X/division/Y computation for stock row 0 / ISO column 6')
    raw=[(ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes() for name in ('acros','velvia')]
    assert [hashlib.sha256(v).hexdigest() for v in raw] == [
        'ffd83376abc31fcbe1d67241064db69af0f36e631ea81e4b0dd3ea6c5eda3dff',
        '1622a5110557acfd83de60d9069f23c1b412e4173491622af7ab7be56b272baa']
    docs=list(map(json.loads,raw))
    for branch in ('photo','live'):
        left,right=[d['parameters'][branch]['gamma']['records'] for d in docs]
        assert all(x[:516]!=y[:516] for x,y in zip(left,right,strict=True))
    with tempfile.TemporaryDirectory() as td:
        p=Path(td)
        peer=cp.CpUnicornHarness(*cp.inspect_elf(cp.build_cp_elf(p)),synthetic_gamma=True)
        host=APWithCP(*ap.parse_ap_elf(ap.build_ap_m3_elf(p)),0x10000000,dict(zip(('A.json','B.json'),raw)))
        host.peer=peer; peer.call(peer.syms['a9clut_cp_boot_init'])
        assert host.request(ap.REQ_SCAN)==0
        for i in range(2): assert host.request(ap.REQ_IMPORT,i,i)==0
        saved=None
        for i in (0,1,0):
            assert host.request(ap.REQ_PREVIEW,i)==0
            status,bank,marker,gen=peer.send_rpc(cp.OP_STATUS,712)
            assert status==0 and marker==0xc0+bank and gen
            if i==0:
                if saved is None: saved=(bank,gen)
                else: assert saved==(bank,gen)
            for b,branch in enumerate(('photo','live')):
                row=52+2*bank+b
                seven=bytes(peer.mu.mem_read(peer.syms['a9clut_gamma_table']+28*row,28))
                vm.mu.mem_write(vm.TEST_TABLE,seven)
                for col,ptr in enumerate(struct.unpack('<7I',seven)):
                    vm.import_record(ptr,bytes(peer.mu.mem_read(ptr,576)))
                    want=bytes(docs[i]['parameters'][branch]['gamma']['records'][0 if b else col])
                    vm.run(vm.TEST_TABLE,col,vm.LV[col%2] if b else vm.PHOTO,
                           ptr,want[:516],want[516:528])
    print('[PASS] ACROS -> Velvia -> ACROS: 42 native work results match the original JSON on the direct branch')


if __name__=='__main__':
    main()
