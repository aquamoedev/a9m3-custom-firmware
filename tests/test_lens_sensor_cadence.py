"""Native sensor table construction and conditional release exclusion.
Stock data/code, no camera. Does NOT establish runtime imager-mode selection.
"""
from pathlib import Path
import sys
import struct
import unittest
from unicorn import arm_const as a
sys.path.insert(0,str(Path(__file__).resolve().parent))
from lens_unlock_replay import CP,ARG,OUT,builder


class SensorCadenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock=builder.STOCK_CPAPP.read_bytes();builder.verify_stock(cls.stock)
        for lo,hi,digest in ((0x4F01D4,0x4F0570,'eba8f60dc4b32cfdc385d7d95d1978bcf1a868de47665718fd055dd69ddd11b5'),
                             (0x4FD458,0x4FE2BC,'dcd6c8d4e6257a996170a2dede1988b30de48ead22a3d080c79e5ca278e562eb'),
                             (0xA130AE,0xA130F8,'cc1c5281324f3aa40c33088b33e36c7700acb35e347588b28888c392c7f9b09a')):
            assert builder.sha256(cls.stock[lo-builder.CP_LOAD_BASE:hi-builder.CP_LOAD_BASE])==digest

    def sensor(self):
        vm=CP(self.stock)
        vm.u.mem_map(0x2600000,0x200000)
        vm.u.reg_write(a.UC_ARM_REG_C1_C0_2,15<<20)
        vm.u.reg_write(a.UC_ARM_REG_FPEXC,1<<30)
        self.assertEqual(vm.run(0xA1195C,0x1955878,count=100000),0x1955878)
        vm.word(0x19555CC,0x1955878)
        # Original constructor installed vtable and all ROM table pointers.
        self.assertEqual(struct.unpack('<I',vm.read(0x1955878,4))[0],0x1080668)
        self.assertEqual(vm.run(0xA1424E,0x1955F3C,0,0x1955878+0x554,count=500000),50)
        self.assertIn(0x3D8A70,vm.trace)
        self.assertIn(0x131DA0,vm.trace)
        return vm

    def test_native_sensor_rows_from_constructor_without_helper_stubs(self):
        vm=self.sensor()
        for mode,half in ((0xA000,7600),(0xA001,8340),(0xA200,7600),(0xA201,8340),
                          (0xA030,5952),(0xA031,8340),(0xC000,1768),(0xC010,1464)):
            vm.u.mem_write(ARG,struct.pack('<III',mode,0,0))
            self.assertEqual(vm.run(0xA0F04A,0x19555CC,0,ARG,OUT,count=50000),0)
            row=vm.read(OUT,0x170)
            self.assertEqual(struct.unpack_from('<I',row,0x24)[0],mode)
            self.assertEqual(struct.unpack_from('<HH',row,0xC6),(half,half))
        # Constructor-default timing inputs, not verified exposure/AF runtime state.

    def test_native_vd_count_conversion_does_not_unconditionally_double_33ms(self):
        vm=self.sensor();state=0x2100000
        for interval in (8,16,30,32,33,66):
            for period in (2133,4266,8533):
                vm.u.mem_write(state,bytes(0x7000))
                vm.word(state+0xBEC,4);vm.word(state+0x9F4,interval)
                vm.word(state+0x7E4,256);vm.u.mem_write(state+0x7F6,struct.pack('<H',8333))
                vm.word(state+0x170C,period);vm.word(state+0x1710,0);vm.word(state+0x6AC,0xA001)
                vm.word(0x1B00504,0)
                for address in (0x1B030A4,0x1B030B2,0x1B03081):vm.byte(address,0)
                vm.boundaries={0xBDF3E2:lambda peer:peer.ret(0)}
                vm.run(0x4F01D4,state,OUT,OUT+4)
                counts=struct.unpack('<II',vm.read(OUT,8))
                # Exact fixture results from stock integer arithmetic. Zero count
                # is not interpreted as a complete valid runtime sensor mode.
                expected={2133:{8:(1,0),16:(2,0),30:(4,0),32:(4,0),33:(4,4),66:(8,8)},
                          4266:{8:(0,0),16:(1,0),30:(2,0),32:(2,0),33:(2,2),66:(4,4)},
                          8533:{8:(0,0),16:(0,0),30:(1,0),32:(1,0),33:(1,1),66:(2,2)}}
                self.assertEqual(counts,expected[period][interval])
                self.assertIn(0xA130AE,vm.trace) # original virtual method, not fixed fake return

    def test_release_exclusion_uses_supplied_count_not_hidden_vendor_identity(self):
        vm=CP(self.stock);state=0x2100000
        for interval in (8,16,33,66):
            for period in (2133,4266,8533):
                vm.u.mem_write(state,bytes(0x7000))
                vm.word(state+0x228,1);vm.word(state+0xBEC,4);vm.word(state+0x9F4,interval)
                vm.word(state+0x170C,period);vm.word(state+0xA28,2)
                vm.word(state+0x7E4,256);vm.u.mem_write(state+0x7F6,struct.pack('<H',8333))
                vm.byte(0x1B03081,0);vm.byte(0x1B0304E,0)
                calls=[]
                def exclusion(peer):
                    calls.append((peer.u.reg_read(a.UC_ARM_REG_R1),peer.u.reg_read(a.UC_ARM_REG_R2),peer.u.reg_read(a.UC_ARM_REG_R3)))
                    peer.ret(1)
                vm.boundaries={0xBB6962:exclusion,0xBB81C0:lambda peer:peer.ret(0),
                               0xBDE07A:lambda peer:peer.ret(0),0xBDF3E2:lambda peer:peer.ret(0)}
                vm.run(0x4FD458,state)
                self.assertEqual(calls,[(1,0 if interval<=32 else 2*period-128,period)])
        # This is bounded arithmetic at a scheduling boundary. Actual timer/ACK
        # delivery and exposure completion are absent, so no frame-rate claim.


if __name__=='__main__':unittest.main(verbosity=2)
