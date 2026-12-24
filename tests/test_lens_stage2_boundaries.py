"""Stage 2 bounded AP focus-message and CP timeout instruction proofs.
No physical timing simulation. Numeric enums are not named from guessed order.
"""
from pathlib import Path
import sys
import struct
import unittest
from unicorn import arm_const as a
from unicorn import arm64_const as a64

sys.path.insert(0,str(Path(__file__).resolve().parent))
from lens_unlock_replay import CP, AP, OUT, STACK, builder


class FocusAP(AP):
    def __init__(self,data):
        super().__init__(data)
        for start,end in ((0x330A000,0x330C000),(0x4509000,0x450A000)):
            self.map(start,end-start);self.u.mem_write(start,data[start:end])

    def _step(self,u,pc,size,_):
        self.trace.append(pc)
        if not 0x330ADF4<=pc<0x330B040:
            raise AssertionError(f'Unexpected AP focus path {pc:#x}')

    def focus(self,mode,change=0,shooting=0,spot=0):
        self.trace.clear()
        self.u.mem_write(0x9000000,b'\xa5'*32)
        for reg,value in zip((a64.UC_ARM64_REG_X0,a64.UC_ARM64_REG_X1,a64.UC_ARM64_REG_X2,
                              a64.UC_ARM64_REG_X3,a64.UC_ARM64_REG_X4),
                             (mode,change,shooting,spot,0x9000000)):
            self.u.reg_write(reg,value)
        self.u.reg_write(a64.UC_ARM64_REG_SP,0x9010000)
        self.u.reg_write(a64.UC_ARM64_REG_LR,0xA000000)
        self.u.emu_start(0x330ADF4,0xA000000,count=1000)
        assert self.u.reg_read(a64.UC_ARM64_REG_PC)==0xA000000
        assert self.u.reg_read(a64.UC_ARM64_REG_SP)==0x9010000
        return bytes(self.u.mem_read(0x9000000,32))


class TimeshiftAP(AP):
    def _step(self,u,pc,size,_):
        self.trace.append(pc)
        if not (0x331C914<=pc<0x331CD14 or 0x1901F0C<=pc<0x1901F24):
            raise AssertionError(f'Unexpected AP timeshift path {pc:#x}')

    def invoke(self,entry,x0,x1,product=1):
        self.trace.clear()
        self.u.mem_write(0x54D5500,struct.pack('<I',product))
        self.u.mem_write(0x9000000,b'\xa5'*32)
        for reg,value in ((a64.UC_ARM64_REG_X0,x0),(a64.UC_ARM64_REG_X1,x1),(a64.UC_ARM64_REG_X2,0x9000000),
                          (a64.UC_ARM64_REG_SP,0x9010000),(a64.UC_ARM64_REG_LR,0xA000000)):
            self.u.reg_write(reg,value)
        self.u.emu_start(entry,0xA000000,count=1000)
        assert self.u.reg_read(a64.UC_ARM64_REG_PC)==0xA000000
        assert self.u.reg_read(a64.UC_ARM64_REG_SP)==0x9010000
        return bytes(self.u.mem_read(0x9000000,32))


def ap_file_offset(raw,va,size=1):
    """Resolve file-backed ELF64 PT_LOAD bytes; no imagebase assumptions for .data."""
    if raw[:6]!=b'\x7fELF\x02\x01':raise ValueError('Expected little-endian ELF64')
    phoff=struct.unpack_from('<Q',raw,32)[0]
    entsize,count=struct.unpack_from('<HH',raw,54)
    matches=[]
    for i in range(count):
        kind,flags,off,start,phys,filesz,memsz,align=struct.unpack_from('<IIQQQQQQ',raw,phoff+i*entsize)
        if kind==1 and start<=va and va+size<=start+filesz:matches.append(off+va-start)
    if len(matches)!=1:raise ValueError('Unmapped or ambiguous file-backed address')
    return matches[0]


def named_enum(raw,va,count):
    rows={}
    for index in range(count):
        off=ap_file_offset(raw,va+index*16,16)
        value,length,string_va=struct.unpack_from('<IIQ',raw,off)
        start=ap_file_offset(raw,string_va)
        end=raw.find(b'\x00',start,start+128)
        if end<0:raise ValueError('Unterminated enum name')
        if value in rows:raise ValueError('Duplicate enum value')
        rows[value]=raw[start:end].decode('ascii')
    return rows


class Stage2Boundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock=builder.STOCK_CPAPP.read_bytes();builder.verify_stock(cls.stock)
        cls.patched=builder.apply_patches(cls.stock,builder.PROFILE,acknowledge_experimental=True)
        for lo,hi,digest in ((0x45111A,0x45115A,'243bfad44b02724b5d3487e2a16c6e0ea1b5b32166020560e9bdf313e2762cf7'),
                             (0x386F8A,0x386FB2,'b39ae27adde3ac705ad5b486b8d2f1f2b61bd6fc88d3898bbe46227d7cc151cd')):
            assert builder.sha256(cls.stock[lo-builder.CP_LOAD_BASE:hi-builder.CP_LOAD_BASE])==digest

    def test_dump_scanner_exact_archive_and_private_path_refusal(self):
        from scan_lens_bk4_dumps import scan
        from test_lens_archived_cadence import ARCHIVES,PARAM_SHA
        report=scan(ARCHIVES/'CX89601_CN2.bin')
        self.assertEqual(report['sha256'],'3f34a20e950b5b13bf4de82861437bb7651490b279db90e07bfded127e5ce562')
        rows=report['bk4_candidates']
        self.assertEqual([r['region_offset'] for r in rows],['0x0','0xf2000'])
        self.assertEqual(rows[0]['record_status'],'KeyError')
        self.assertEqual(rows[1]['sha256'],PARAM_SHA)
        with self.assertRaises(ValueError):scan(builder.HERE/'ssh-channel/never-read')

    def test_explicit_named_focus_descriptors_to_cp_receiver(self):
        raw=builder.STOCK_AP.read_bytes()
        self.assertEqual(builder.sha256(raw),builder.EXPECTED_AP_SHA256)
        modes=named_enum(raw,0x5001948,7)
        offset=ap_file_offset(raw,0x5001948,112)
        self.assertEqual(builder.sha256(raw[offset:offset+112]),'a182f8431aa9dcaad8577415ab61df324e6bb92afda4047f4f02a1888ed5147c')
        self.assertEqual(modes,{0:'FOCUS_MODE_MENU_DIAL_AF_S',1:'FOCUS_MODE_MENU_DIAL_AF_A',
                               2:'FOCUS_MODE_MENU_DIAL_AF_C',3:'FOCUS_MODE_MENU_DIAL_PF',
                               4:'FOCUS_MODE_MENU_DIAL_DMF',5:'FOCUS_MODE_MENU_DIAL_SEMI_MANUAL',
                               6:'FOCUS_MODE_MENU_DIAL_MF'})
        self.assertEqual(named_enum(raw,0x4FEA248,2),{0:'GENERAL_SHOOTING_MODE_STILL',1:'GENERAL_SHOOTING_MODE_MOVIE'})
        # Registration record has explicit row count/pointer, not guessed adjacent strings.
        self.assertEqual(struct.unpack_from('<QQ',raw,ap_file_offset(raw,0x5A1C4C0,16)),(7,0x5001948))
        ap=FocusAP(raw);vm=CP(self.stock)
        for mode,still,movie in ((0,2,2),(1,4,4),(2,3,1),(4,6,6),(6,0,0)):
            for shooting,expected in ((0,still),(1,movie)):
                message=ap.focus(mode,shooting=shooting)
                self.assertEqual(message[8],expected,modes[mode])
                vm.u.mem_write(OUT,message);vm.byte(0x1B0307A,0)
                vm.u.reg_write(a.UC_ARM_REG_R1,message[8]);vm.u.reg_write(a.UC_ARM_REG_R4,OUT)
                vm.run(0x386F8A,end=0x386FB2)
                self.assertEqual(struct.unpack('<I',vm.read(0x16B7BC8+0x7D4,4))[0],expected)
        # CP still AF-C=3 is not category4, ShutterType4, or sequencer mode3.

    def test_named_focus_can_be_remapped_in_native_cp_snapshot(self):
        raw=builder.STOCK_AP.read_bytes();modes=named_enum(raw,0x5001948,7)
        ap=FocusAP(raw);source=0x16B7BC8;destination=0x2100000
        self.assertEqual(builder.sha256(self.stock[0x95AE22-builder.CP_LOAD_BASE:0x95AE98-builder.CP_LOAD_BASE]),
                         '11717bb51ea2effeac860e21fa59514026f67d7576e22e1c8b03bc7aafa9c09a')
        for mode,normal in ((0,2),(1,4),(2,3),(4,6),(6,0)):
            for selection in (0,1,2,3,4):
                vm=CP(self.stock)
                vm.u.mem_write(source,bytes(0xEF4))
                message=ap.focus(mode,shooting=0)
                vm.u.mem_write(OUT,message);vm.byte(0x1B0307A,0)
                vm.u.reg_write(a.UC_ARM_REG_R1,message[8]);vm.u.reg_write(a.UC_ARM_REG_R4,OUT)
                vm.run(0x386F8A,end=0x386FB2)
                vm.word(source+0x25C,selection)
                services=[]
                def take(peer):services.append(('take',peer.u.reg_read(a.UC_ARM_REG_R0)));peer.ret(0)
                def release(peer):services.append(('release',peer.u.reg_read(a.UC_ARM_REG_R0)));peer.ret(0)
                vm.boundaries={0x638E5C:take,0x638814:release}
                vm.run(0x95AE22,destination,count=20000)
                expected=2 if selection==3 and normal in (3,4) else normal
                self.assertEqual(struct.unpack('<I',vm.read(destination+0x7D4,4))[0],expected,modes[mode])
                self.assertEqual(struct.unpack('<I',vm.read(source+0x7D4,4))[0],normal)
                self.assertIn(0x6750C0,vm.trace) # original whole-snapshot copy
                self.assertIn(0xB2F286,vm.trace) # stock feature stub returns0
                self.assertEqual(services,[('take',52),('release',52)])
        # +25C=3 semantic name remains unknown. AP's named AF-C request does not
        # imply every downstream snapshot retains CP mode3.

    def test_numeric_focus_mapping_and_native_cp_store(self):
        ap=FocusAP(builder.STOCK_AP.read_bytes())
        vm=CP(self.stock)
        self.assertEqual(struct.unpack_from('<II',self.stock,0x13A97AC-builder.CP_LOAD_BASE),
                         (0x4023,0x386EF5))
        for mode,normal in ((0,2),(1,4),(2,3),(4,6),(6,0)):
            for change in (0,1):
                for shooting in (0,1):
                    for spot in (0,1,2,3):
                        message=ap.focus(mode,change,shooting,spot)
                        expected=1 if mode==2 and shooting==1 else normal
                        if spot in (1,2):expected=0
                        self.assertEqual(message[8],expected)
                        self.assertEqual(message[10],change)
                        self.assertEqual(message[:8]+message[9:10]+message[11:],b'\xa5'*30)
                        vm.u.mem_write(OUT,message)
                        vm.byte(0x1B0307A,0) # disable optional native log
                        vm.u.reg_write(a.UC_ARM_REG_R1,message[8])
                        vm.u.reg_write(a.UC_ARM_REG_R4,OUT)
                        # Bounded tail, not claim that earlier focus transitions are replayed.
                        vm.run(0x386F8A,end=0x386FB2)
                        self.assertEqual(struct.unpack('<I',vm.read(0x16B7BC8+0x7D4,4))[0],expected)
                        self.assertEqual(vm.read(0x16B7BC8+0x86C,1),bytes([change]))
        print('80 AP focus-message cases joined to native CP store tail; numeric binding only')

    def test_timeshift_input_gate_is_not_proof_of_no_ap_exclusion(self):
        vm=TimeshiftAP(builder.STOCK_AP.read_bytes())
        for setting in (0,1):
            for prohibited in (0,1):
                out=vm.invoke(0x331CBD4,setting,prohibited)
                self.assertEqual(struct.unpack_from('<I',out,8)[0],int(setting==0 and prohibited==0))
                self.assertEqual(out[:8]+out[12:],b'\xa5'*28)
        durations=(5,10,20,30,40,50,60,70,80,90,100,200,300,400,500,600,700,800,900,1000)
        for enum,duration in enumerate(durations):
            for trigger in range(3):
                out=vm.invoke(0x331C914,enum,trigger)
                self.assertEqual(struct.unpack_from('<II',out,8),(trigger+1,duration))
                self.assertEqual(out[:8]+out[16:],b'\xa5'*24)
        # Prohibited status is an explicit upstream input, still to be causally traced.

    def test_native_sync_timeout_clears_state_and_calls_error(self):
        for image in (self.stock,self.patched):
            vm=CP(image)
            for pending in (0,1):
                for armed in (0,1):
                    for callback in (0,0xB2FE17):
                        state=0x1AAF30C;events=[]
                        vm.word(state+0x24,pending);vm.word(state+0x3C,armed)
                        vm.word(state+0x40,callback)
                        def cancel(peer):
                            events.append(('cancel',peer.u.reg_read(a.UC_ARM_REG_R0)));peer.ret()
                        def log(peer):events.append(('log',));peer.ret()
                        def cb(peer):events.append(('callback',peer.u.reg_read(a.UC_ARM_REG_R0)));peer.ret()
                        vm.boundaries={0x450DA8:cancel,0xBDF3E2:log,0xB2FE16:cb}
                        vm.run(0x45111A,end=0x451A6E)
                        triggered=bool(pending and armed)
                        self.assertEqual(events,([('cancel',1),('log',)]+([('callback',0xF1)] if callback else [])) if triggered else [])
                        self.assertEqual(struct.unpack('<I',vm.read(state+0x24,4))[0],0 if triggered else pending)
                        self.assertEqual(struct.unpack('<I',vm.read(state+0x40,4))[0],0 if triggered else callback)
        print('16 native sync-timeout window cases: error callback 0xF1, not a demonstrated graceful frame wait')


if __name__=='__main__':unittest.main(verbosity=2)
