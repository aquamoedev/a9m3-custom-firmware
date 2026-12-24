"""Read the SECOND archived BK4 region with actual stock CP instructions.

No camera or live backups. First-region absence is not whole-file absence.
Native binder, pointer/length decoder, reader and memcpy execute in Unicorn;
semaphores and bulk lookup diagnostics are fixtures. Archive != current camera NVRAM.
"""
from pathlib import Path
import struct
import json
import unittest
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from lens_unlock_replay import CP, ARG, OUT, builder

ARCHIVES=builder.STOCK_CPAPP.parents[3]/'0110_backup/SYSIPSX-DSLR/OS'
BLOB=0x04000000
SECOND_ROOT=0x1B2E9E4
PARAM_RAM=0x1B77C2A
PARAM_SHA='1af82f60b217e2756413ac44c9a5f0b2c90c2754d1199e878f4acf998508b112'


def second_offset(blob):
    if blob[12:15]!=b'BK4':raise ValueError('Not BK4')
    offset=(sum(struct.unpack_from('<II',blob,24))+4095)&~4095
    if offset<=0 or offset+256>len(blob) or blob[offset+12:offset+15]!=b'BK4':
        raise ValueError('No valid second region')
    return offset


def decode(blob,base,ident):
    groups=struct.unpack_from('<I',blob,base+16)[0]
    group,index=ident>>16,ident&65535
    if group>=groups:raise KeyError(ident)
    count,first=struct.unpack_from('<HI',blob,base+256+6*group)
    if index>=count:raise KeyError(ident)
    _,descriptor=struct.unpack_from('<HI',blob,base+256+6*groups+6*(first+index))
    if descriptor==0xffffffff:raise KeyError(ident)
    tag,offset=descriptor>>24,descriptor&0xffffff
    size=tag if tag not in (0,255) else struct.unpack_from('<H',blob,base+offset)[0]
    start=base+offset+(4 if tag==0 else 2 if tag==255 else 0)
    if start+size>len(blob):raise ValueError('Truncated payload')
    return blob[start:start+size]


def bind_second(vm,blob):
    vm.u.mem_map(BLOB,(len(blob)+4095)&~4095)
    vm.u.mem_write(BLOB,blob)
    # Header's leading base is the native caller's 0x04000000 for these blobs.
    offset=second_offset(blob)
    assert struct.unpack_from('<I',blob,0)[0]==BLOB
    assert vm.run(0xC84682,BLOB)==BLOB+offset
    assert vm.run(0x5B40D8,BLOB+offset)==0
    groups=struct.unpack_from('<I',blob,offset+16)[0]
    assert struct.unpack('<III',vm.read(SECOND_ROOT,12))==(BLOB+offset,BLOB+offset+256,BLOB+offset+256+6*groups)
    return offset


def read_parameter(vm,ident,dest,capacity):
    locks=[]
    vm.word(0x147BBD4+3*4,0x1234)
    def semaphore(peer,kind):
        from unicorn import arm_const as a
        assert peer.u.reg_read(a.UC_ARM_REG_R0)==0x1234
        locks.append(kind);peer.ret(0)
    vm.boundaries={0x64B8F8:lambda peer:semaphore(peer,'lock'),
                   0x64BC40:lambda peer:semaphore(peer,'unlock')}
    result=vm.run(0xC83C48,ident,dest,capacity)
    assert locks==['lock','unlock']
    return result


class ArchivedCadenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock=builder.STOCK_CPAPP.read_bytes();builder.verify_stock(cls.stock)
        cls.patched=builder.apply_patches(cls.stock,builder.PROFILE,acknowledge_experimental=True)
        cls.evidence=json.loads((Path(__file__).parent/'lens_archived_cadence_evidence.json').read_text())
        assert cls.evidence['cp_sha256']==builder.sha256(cls.stock)
        for span in cls.evidence['spans']:
            lo=int(span['start'],16)-builder.CP_LOAD_BASE
            hi=int(span['end_exclusive'],16)-builder.CP_LOAD_BASE
            assert builder.sha256(cls.stock[lo:hi])==span['sha256']

    def test_all_twelve_second_regions_native_reader(self):
        paths=sorted(ARCHIVES.glob('*.bin'));self.assertEqual(len(paths),12)
        for path in paths:
            blob=path.read_bytes()
            expected_identity=next(r for r in self.evidence['regions'] if r['file']==path.name)
            self.assertEqual(builder.sha256(blob),expected_identity['sha256'])
            with self.assertRaises(KeyError):decode(blob,0,0x300af)
            offset=second_offset(blob);self.assertEqual(offset,0xf2000)
            expected=decode(blob,offset,0x300af)
            self.assertEqual(len(expected),256)
            self.assertEqual(builder.sha256(expected),PARAM_SHA)
            vm=CP(self.stock);bind_second(vm,blob)
            vm.u.mem_write(OUT-4,b'\xa5'*264)
            self.assertEqual(read_parameter(vm,0x300af,OUT,256),256)
            self.assertEqual(vm.read(OUT-4,264),b'\xa5'*4+expected+b'\xa5'*4)
            self.assertIn(0xC84428,vm.trace)
            self.assertIn(0xC8454C,vm.trace)
            self.assertIn(0xC844BC,vm.trace)
            self.assertIn(0x6750C0,vm.trace)
            # Missing item preserves destination; does not silently use synthetic defaults.
            vm.u.mem_write(OUT,b'\xa5'*256)
            self.assertEqual(read_parameter(vm,0x3ffff,OUT,256),0xffffffff)
            self.assertEqual(vm.read(OUT,256),b'\xa5'*256)
        print('12 regional second BK4 records: native binder/reader equals independent decode')

    def test_wait_threshold_default_and_first_region_bulk_lookup(self):
        # First slot at 50A7C8, including both choices of the ID table.
        dest = 0x1B03048
        poison = b'\xa5' * 256
        paths = sorted(ARCHIVES.glob('*.bin'))
        self.assertEqual(len(paths), 12)
        for path in paths:
            with self.subTest(archive=path.name):
                blob = path.read_bytes()
                vm = CP(self.stock)
                offset = bind_second(vm, blob)
                self.assertEqual(vm.run(0x5B4060, BLOB), 0)
                with self.assertRaises(KeyError):
                    decode(blob, 0, 0x30072)
                self.assertEqual(decode(blob, offset, 0x30072), bytes(256))
                self.assertEqual(vm.read(0x13C0534, 4), struct.pack('<I', dest))
                self.assertEqual(vm.read(0x13C05FC, 4), struct.pack('<I', 256))
                vm.word(0x147BBD4 + 12, 0x1234)
                # Semaphore and error-reporting services only. Both roots are bound.
                vm.boundaries = {pc: lambda peer: peer.ret(0) for pc in
                                 (0x64B8F8, 0x64BC40, 0xC83FA6, 0xBDF3E2)}
                for ids in (0x13C057C, 0x13C05BC):
                    self.assertEqual(vm.read(ids, 4), struct.pack('<I', 0x30072))
                    vm.u.mem_write(dest, poison)
                    result = vm.run(0x566D48, ids, 0x13C0534, 0x13C05FC, 15)
                    self.assertEqual(result, 0xFFFFFFFF)
                    self.assertIn(0xC842E4, vm.trace)
                    self.assertNotIn(0xC84428, vm.trace)
                    self.assertEqual(vm.read(dest, 256), poison)
                self.assertEqual(read_parameter(vm, 0x30072, dest, 256), 256)
                self.assertIn(0xC84428, vm.trace)
                self.assertEqual(vm.read(dest, 256), bytes(256))

    def test_second_reader_oversize_stops_at_error_boundary(self):
        blob=(ARCHIVES/'CX89601_CN2.bin').read_bytes()
        vm=CP(self.stock);bind_second(vm,blob)
        vm.word(0x147BBD4+12,0x1234)
        vm.u.mem_write(OUT,b'\xa5'*256)
        vm.boundaries={0x64B8F8:lambda peer:peer.ret(0)}
        # Do not fake the fatal handler returning: stop BEFORE error formatting.
        from unicorn import arm_const as a
        vm.u.reg_write(a.UC_ARM_REG_SP,0x2080000)
        vm.u.reg_write(a.UC_ARM_REG_LR,0x100001)
        for reg,value in ((a.UC_ARM_REG_R0,0x300af),(a.UC_ARM_REG_R1,OUT),(a.UC_ARM_REG_R2,255)):
            vm.u.reg_write(reg,value)
        vm.u.emu_start(0xC83C49,0x67E4E0,count=20000)
        self.assertEqual(vm.u.reg_read(a.UC_ARM_REG_PC),0x67E4E0)
        self.assertEqual(vm.read(OUT,256),b'\xa5'*256)
        self.assertNotIn(0x6750C0,vm.trace)

    def test_real_archived_tables_drive_native_cadence(self):
        blob=(ARCHIVES/'CX89601_CN2.bin').read_bytes()
        for data in (self.stock,self.patched):
            vm=CP(data);bind_second(vm,blob)
            self.assertEqual(read_parameter(vm,0x300af,PARAM_RAM,256),256)
            vm.boundaries={0xBDF3E2:lambda peer:peer.ret(0)}
            for row in (0,1):
                for selector,fallback in enumerate((33,66,200,8)):
                    for rate in (0,5,10,15,20,30,60,120):
                        for boost in (0,1):
                            for floor_flag in (0,1):
                                vm.u.mem_write(ARG,bytes(0x40))
                                vm.word(ARG,1);vm.word(ARG+4,1)
                                vm.byte(ARG+9,boost);vm.word(ARG+12,rate)
                                vm.word(ARG+16,selector);vm.word(ARG+44,row)
                                vm.word(ARG+(24,28,32,20)[selector],rate)
                                vm.byte(ARG+49,floor_flag);vm.byte(0x1B030B7,0)
                                actual=vm.run(0x554D54,ARG)
                                interval=1000//rate if rate else 0 if boost else fallback
                                self.assertEqual(actual,max(interval,33 if floor_flag else 8))
            # Native archives establish fallback 66 ms for Mid, NOT a vendor-specific 66-ms floor.
        print('512 archived-table cadence runs: archived defaults Hi+8 Hi33 Mid66 Lo200 ms; custom override verified')


if __name__=='__main__':unittest.main(verbosity=2)
