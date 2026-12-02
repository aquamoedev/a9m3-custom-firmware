#!/usr/bin/env python3
"""Offline evidence-bounded CP/AP regression suite (standard-library unittest).
Run with an existing Python containing Unicorn and Capstone. No pytest needed.
"""
from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import arm_const as a

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lens_unlock_replay import CP, AP, LENS, ARG, OUT, STACK, builder


class LensUnlockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = builder.STOCK_CPAPP.read_bytes()
        builder.verify_stock(cls.stock)
        cls.patched = builder.apply_patches(cls.stock, builder.PROFILE, acknowledge_experimental=True)

    def test_stock_evidence_commitments_and_all_legacy_sites(self):
        evidence=json.loads((Path(__file__).parent/'lens_unlock_stock_evidence.json').read_text())
        self.assertEqual(evidence['stock_cp_sha256'],builder.sha256(self.stock))
        for row in evidence['spans']:
            lo=int(row['start'],16)-builder.CP_LOAD_BASE
            hi=int(row['end_exclusive'],16)-builder.CP_LOAD_BASE
            self.assertEqual(builder.sha256(self.stock[lo:hi]),row['sha256'],row['name'])
        self.assertEqual(len(evidence['legacy_sites']),24)
        for row in evidence['legacy_sites']:
            off=int(row['va'],16)-builder.CP_LOAD_BASE
            before=bytes.fromhex(row['stock'])
            self.assertEqual(self.stock[off:off+len(before)],before,row['name'])
        # Named diagnostic joins secondary wrapper's FPS fields to actual UI rate labels.
        for va,name in ((0x121E7FB,b'customFps_Elec_HiPlus'),(0x121E83D,b'customFps_Elec_Hi'),
                        (0x121E87B,b'customFps_Elec_Mid'),(0x121E8BA,b'customFps_Elec_Lo')):
            self.assertIn(name,self.stock[va-builder.CP_LOAD_BASE:].split(b'\x00',1)[0])

    def test_cadence_parameter_descriptor_and_first_region_absence(self):
        def word(va):return struct.unpack_from('<I',self.stock,va-builder.CP_LOAD_BASE)[0]
        self.assertEqual(word(0x13C053C),0x1B77C2A)
        self.assertEqual(word(0x13C0584),0x300AF)
        self.assertEqual(word(0x13C05C4),0x300AF)
        self.assertEqual(word(0x13C0604),0x100)
        region=builder.STOCK_CPAPP.parents[3]/'0110_backup/SYSIPSX-DSLR/OS'
        paths=sorted(region.glob('*.bin'))
        self.assertEqual(len(paths),12)
        for path in paths:
            blob=path.read_bytes()
            self.assertEqual(blob[12:15],b'BK4')
            self.assertGreater(struct.unpack_from('<I',blob,16)[0],3)
            self.assertEqual(struct.unpack_from('<H',blob,256+6*3)[0],0,path.name)
        # First region only! The second region DOES contain this record; see
        # test_lens_archived_cadence.py for native second-region reader verification.

    def test_exact_delta_and_stock_defaults(self):
        self.assertEqual(builder.apply_patches(self.stock), self.stock)
        delta = builder.describe_delta(self.stock, self.patched)
        self.assertEqual(delta["changed_byte_count"], 1)
        self.assertEqual(delta["cp_vas"], ["0xb2fc9d"])
        self.assertEqual(delta["ospi_raw_offsets"], [hex(0x200000 + (0xB2FC9D - 0x108000 ^ 1))])
        self.assertEqual(delta["dirty_4k_sector_count"], 1)
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        for p in builder.PATCHES:
            before = list(md.disasm(p["expected"], p["va"]))
            after = list(md.disasm(p["patched"], p["va"]))
            self.assertEqual([(i.mnemonic, i.op_str) for i in before], [("bne", "#0xb2fcbc")])
            self.assertEqual([(i.mnemonic, i.op_str) for i in after], [("b", "#0xb2fcbc")])
        # Every byte outside this exact one-byte delta is identical, including AP-independent safety code.
        off = 0xB2FC9D - builder.CP_LOAD_BASE
        self.assertEqual(self.stock[:off], self.patched[:off])
        self.assertEqual(self.stock[off + 1:], self.patched[off + 1:])

    def test_reject_modified_input_and_unacknowledged_profile(self):
        with self.assertRaises(ValueError):
            builder.apply_patches(self.stock, builder.PROFILE)
        with self.assertRaises(ValueError):
            builder.apply_patches(self.stock, "v2-force-capabilities", acknowledge_experimental=True)
        with self.assertRaises(ValueError):
            builder.apply_patches(self.patched, builder.PROFILE, acknowledge_experimental=True)
        with self.assertRaises(ValueError):
            builder.apply_patches(self.stock[:-1])
        with patch.object(builder, "PATCHES", ({"name":"bad", "va":0xB2FC9C, "expected":b"xx", "patched":b"yy"},)):
            with self.assertRaises(ValueError):
                builder.apply_patches(self.stock, builder.PROFILE, acknowledge_experimental=True)

    def test_ospi_payload_and_manifest(self):
        # Only the test's own temporary directory is removed by TemporaryDirectory.
        with tempfile.TemporaryDirectory(prefix="lens-unlock-test-") as temp:
            dest = Path(temp) / "build"
            manifest = builder.build(output_dir=dest, profile=builder.PROFILE, acknowledge_experimental=True)
            self.assertEqual((dest / "cpapp-b.bin").read_bytes(), self.patched)
            swapped = (dest / "cpapp-b.ospi-bswap16.bin").read_bytes()
            self.assertEqual(builder.bswap16(swapped), self.patched)
            self.assertEqual(builder.bswap16(b"\x01\x02\x03\x04"), b"\x02\x01\x04\x03")
            self.assertEqual(manifest["output_ospi_payload_sha256"], builder.sha256(swapped))
            self.assertEqual(json.loads((dest / "build-manifest.json").read_text()), manifest)
            self.assertFalse(manifest["hardware_ready"])
            self.assertEqual(len(manifest["indirect_effects"]),2)
            self.assertIn("not global runtime timing equivalence",manifest["preservation_scope"])
            self.assertEqual({p.name for p in dest.iterdir()}, {"cpapp-b.bin", "cpapp-b.ospi-bswap16.bin", "build-manifest.json"})
            with self.assertRaises(FileExistsError):
                builder.build(output_dir=dest)
        with self.assertRaises(ValueError):
            builder.bswap16(b"x")
        with self.assertRaises(ValueError):
            builder.build(output_dir=builder.HERE / "ssh-channel/forbidden")
        with self.assertRaises(ValueError):
            builder.build(source=builder.HERE / "ssh-channel/forbidden")

    def test_classifier_exhaustive_16bit_ids_unchanged(self):
        # Real stock classifier for every 16-bit ID; retained untouched in patched image.
        vm = CP(self.stock)
        vm.u.mem_write(0x14BA640, bytes(32))
        for ident in range(65536):
            vm.run(0xB2FDD4, ident)
            actual = vm.read(0x1BD1328, 1)[0]
            self.assertEqual(actual, int(ident >> 14 > 2 and ident & 0xFFF != 0xFFF), hex(ident))
        for override in (1, 2, 255):
            vm.byte(0x14BA657, override)
            for ident in (0x8051, 0xC123, 0xCFFF, 0xFFFF):
                vm.run(0xB2FDD4, ident)
                self.assertEqual(vm.read(0x1BD1328, 1)[0], int(override == 1))

    def test_predicate_matrix_and_negative_controls(self):
        stock, pat = CP(self.stock), CP(self.patched)
        ids = (0, 0x8051, 0x813B, 0xBFFE, 0xBFFF, 0xC000, 0xC123, 0xC890, 0xF001, 0xCFFF, 0xDFFF, 0xEFFF, 0xFFFF)
        count = 0
        for ident in ids:
            flag = int(ident >> 14 > 2 and ident & 0xFFF != 0xFFF)
            for category in (0, 1, 4, 5, 6):
                for status in (0, 1, 5):
                    for present in (0, 1):
                        for b51 in (0, 4, 0x80):
                            for override in (0, 1, 2):
                                kw = dict(category=category,status=status,present=present,byte51=b51,override=override)
                                stock.lens(ident, **kw);pat.lens(ident, **kw)
                                before, after = stock.run(0xB2FC7C), pat.run(0xB2FC7C)
                                expected = int(present == 1 and (category != 4 or flag != 1 or status < 1 or b51 & 0x80 != 0))
                                if override: expected = int(override == 2)
                                self.assertEqual(before, expected)
                                self.assertEqual(after, int(present == 1) if not override else int(override == 2))
                                self.assertEqual(stock.read(LENS,0x200),pat.read(LENS,0x200))
                                self.assertEqual(stock.read(0x1BD1328,1),pat.read(0x1BD1328,1))
                                self.assertEqual(stock.writes,pat.writes)  # leaf predicate has no non-stack writes
                                if not flag or category != 4 or status < 1 or b51 & 0x80 or not present or override:
                                    self.assertEqual(before,after)
                                count += 1
        print(f"predicate matrix: {count} paired cases")
        # Null pointer only under stock-valid no-lens paths; do not hide invalid dereferences.
        for vm in (stock,pat):
            vm.lens(pointer=False,present=0,category=0,status=0)
            self.assertEqual(vm.run(0xB2FC7C),0)
            self.assertEqual(vm.run(0xB28810),0)
            self.assertEqual(vm.run(0xB2887C),0)

    def test_real_caller_predicate_wrapper_cadence_join(self):
        stock, pat = CP(self.stock), CP(self.patched)
        count = 0
        for ident in (0x8051,0x813B,0xC123,0xC890,0xF001,0xFFFF):
            for rate in (5,10,15,20,30,60,120):
                for selector in range(4):
                    for boost in (0,1):
                        for floor in (8,16,33,66):
                            for vm in (stock,pat):vm.lens(ident)
                            before=stock.joined_secondary_cadence(rate,selector,floor=floor,boost=boost)
                            after=pat.joined_secondary_cadence(rate,selector,floor=floor,boost=boost)
                            base=max(1000//rate,floor)
                            flagged=ident in (0xC123,0xC890,0xF001)
                            self.assertEqual(before,max(base,33) if flagged else base)
                            self.assertEqual(after,base)
                            self.assertIn(0xB2FC7C,pat.trace)
                            self.assertIn(0xBD193E,pat.trace)
                            self.assertIn(0x554D54,pat.trace)
                            if floor==66:self.assertEqual(before,after)  # experiment does NOT remove 15-fps table floor
                            count+=1
        print(f"joined native secondary caller: {count} paired cases (synthetic mode/table state)")

    def test_primary_caller_and_nontarget_shutter_selector_controls(self):
        stock, pat = CP(self.stock), CP(self.patched)
        for ident in (0x8051,0xC123):
            for rate in (5,10,15,20,30,60,120):
                for selector in range(4):
                    for boost in (0,1):
                        for first_floor in (0,1):
                            for vm in (stock,pat):vm.lens(ident)
                            before=stock.joined_primary_cadence(rate,selector,boost=boost,first_floor=first_floor)
                            after=pat.joined_primary_cadence(rate,selector,boost=boost,first_floor=first_floor)
                            base=max(1000//rate,8)
                            self.assertEqual(before,max(base,33) if ident==0xC123 or first_floor else base)
                            self.assertEqual(after,max(base,33) if first_floor else base)
                            self.assertIn(0xBD18A2,pat.trace)
        # Native selector >=5 chooses auxiliary table path; flags do not affect it.
        # Do not label these selectors AF-S/MF without independently proven enum binding.
        for vm in (stock,pat):vm.lens(0xC123)
        for selector in (0,1,3):
            self.assertEqual(stock.joined_secondary_cadence(120,selector,shutter_selector=5),
                             pat.joined_secondary_cadence(120,selector,shutter_selector=5))

    def test_cadence_floor_controls_zero_and_debug(self):
        vm=CP(self.patched)
        for rate in (5,10,15,20,30,60,120):
            for selector in range(4):
                for boost in (0,1):
                    for first,second in ((0,0),(1,0),(0,1),(1,1)):
                        got=vm.cadence(rate,selector,first_floor=first,vendor_floor=second,boost=boost)
                        self.assertEqual(got,max(1000//rate,33 if first or second else 8))
        # Zero rate retains per-mode fallback, not division by zero.
        for selector,fallback in enumerate((33,66,100,8)):
            self.assertEqual(vm.cadence(0,selector),fallback)
        self.assertEqual(vm.cadence(0,boost=1),8)
        vm.cadence(120)
        for debug,expected in ((1,8),(2,16)):
            vm.byte(0x1B030B7,debug)
            self.assertEqual(vm.run(0x554D54,ARG),expected)

    def test_capability_leaves_and_shift_clamp_unchanged(self):
        stock,pat=CP(self.stock),CP(self.patched)
        for ident in (0x8051,0x813B,0xC123):
            for cap in (0,1,2,3):
                for vm in (stock,pat):
                    vm.lens(ident)
                    vm.byte(LENS+0x161,cap*2)
                for entry in (0xB28810,0xB2887C,0xB28922,0xB28974,0xB2F0CC):
                    self.assertEqual(stock.run(entry),pat.run(entry))
                for request in range(4):
                    for vm in (stock,pat):
                        vm.byte(0x1BD0D87,1) # duplicate switch state: native packet construction, no UART send
                        vm.run(0x4505C4,1,request)
                    self.assertEqual(stock.read(0x1BD0D89,3),pat.read(0x1BD0D89,3))
                    self.assertEqual((pat.read(0x1BD0D8B,1)[0]>>1)&3,min(cap,request))
                    self.assertEqual(stock.writes,pat.writes)

    def test_native_command_rejection_and_info7_filter_preserved(self):
        stock,pat=CP(self.stock),CP(self.patched)
        for vm in (stock,pat):
            vm.lens()
            vm.u.mem_write(OUT,b"\x5b\x00\x07")
            self.assertEqual(vm.run(0x451E58,OUT,0),2) # command-support rejects unsupported opcode
            vm.byte(LENS+0x22,0)
            self.assertEqual(vm.run(0x451E58,OUT,0),1) # detached/invalid protocol
            vm.byte(LENS+0x22,1);vm.byte(0x1AAF321,0)
            self.assertEqual(vm.run(0x451E58,OUT,0),1) # transport disabled
            vm.u.mem_write(OUT,b"\xff"*64)
            vm.run(0xB2FE22,OUT)
        self.assertEqual(stock.read(OUT,64),pat.read(OUT,64))
        self.assertEqual(stock.writes,pat.writes)
        self.assertNotEqual(pat.read(OUT,64),b"\xff"*64)

    def test_legacy_v2_counterexamples_on_sony_like_id(self):
        # Two exact historical replacements demonstrate why V2 is withdrawn.
        unsafe=bytearray(self.stock)
        for va,old,new in ((0xB28982,'c0f3c010','01207047'),(0x45060E,'b8bf1946','00bf00bf')):
            off=va-builder.CP_LOAD_BASE
            self.assertEqual(self.stock[off:off+4],bytes.fromhex(old))
            unsafe[off:off+4]=bytes.fromhex(new)
        stock,legacy=CP(self.stock),CP(bytes(unsafe))
        for vm in (stock,legacy):vm.lens(0x8051)
        self.assertEqual(stock.run(0xB28974),0)
        self.assertEqual(legacy.run(0xB28974),1) # no vendor predicate in this replacement
        for vm in (stock,legacy):
            vm.byte(0x1BD0D87,1)
            vm.run(0x4505C4,1,3)
        self.assertEqual((stock.read(0x1BD0D8B,1)[0]>>1)&3,0)
        self.assertEqual((legacy.read(0x1BD0D8B,1)[0]>>1)&3,3)

    def test_native_attach_classification_error_controls(self):
        stock,pat=CP(self.stock),CP(self.patched)
        for ident in (0x8051,0xC123,0xFFFF):
            for protocol in (0,1,3):
                for firmware_error in (0,1,255):
                    for vm in (stock,pat):
                        vm.lens(ident)
                        packet=bytearray(0x24)
                        packet[1]=protocol
                        packet[5]=firmware_error
                        struct.pack_into('<H',packet,10,ident)
                        vm.u.mem_write(OUT,bytes(packet))
                        def response(peer):
                            dst=peer.u.reg_read(a.UC_ARM_REG_R0)
                            peer.u.mem_write(dst,struct.pack('<II',1,OUT))
                            peer.ret(0)
                        def length(peer):
                            dst=peer.u.reg_read(a.UC_ARM_REG_R0)
                            peer.u.mem_write(dst,struct.pack('<II',0,0x24))
                            peer.ret(0)
                        vm.boundaries={0xB26E66:response,0xB27250:length,
                                       0xB274C2:lambda peer:peer.ret(0),
                                       0xB26EC8:lambda peer:peer.ret(0),
                                       0xBDF3E2:lambda peer:peer.ret(0)}
                    before=stock.run(0x4577C8,0)
                    after=pat.run(0x4577C8,0)
                    expected=3 if protocol in (0,3) else 2 if firmware_error else 0
                    self.assertEqual((before,after),(expected,expected))
                    self.assertEqual(stock.read(LENS,0x200),pat.read(LENS,0x200))
                    self.assertEqual(stock.writes,pat.writes)
                    self.assertIn(0x6750C0,pat.trace) # actual stock memcpy, not fabricated copy result
                    if ident==0xC123:self.assertIn(0xB2FE22,pat.trace)
        # These are attach-error controls, NOT a proof of all real motor/aperture faults.

    def test_ap_boost_message_to_native_cp_cadence_wrapper(self):
        ap=AP(builder.STOCK_AP.read_bytes())
        stock,pat=CP(self.stock),CP(self.patched)
        state=0x16B7BC8 # native 95b31a getter returns this state
        # Real CP dispatch descriptor maps AP message ID 4170 to Thumb handler.
        self.assertEqual(struct.unpack_from('<II',self.stock,0x13AAF58-builder.CP_LOAD_BASE),(0x4170,0x38679D))
        self.assertEqual(struct.unpack_from('<II',self.stock,0x13AAF6C-builder.CP_LOAD_BASE),(0x416F,0x386721))
        for ident in (0x8051,0xC123):
            for enum,rate in enumerate((120,60,30,20,15,10,5)):
                message=ap.spot_boost(enum,1) # stock product table index1 enables FPS mapping
                results=[]
                for vm in (stock,pat):
                    vm.lens(ident)
                    vm.cadence_tables(8)
                    vm.u.mem_write(state,bytes(0x400))
                    vm.byte(0x1B0307A,0) # disable optional logging
                    vm.u.mem_write(OUT,message)
                    self.assertEqual(vm.run(0x38679C,OUT),1)
                    self.assertEqual(vm.read(state+0x136,1),bytes([rate]))
                    vm.u.mem_write(OUT,b'\x00'*8+b'\x01\x00')
                    self.assertEqual(vm.run(0x386720,OUT),1)
                    self.assertEqual(vm.read(state+0x134,1),b'\x01')
                    # Native wrapper state is not reconstructed from host-computed rate.
                    vm.word(state+0x148,1)
                    vm.byte(ARG,1)
                    predicate=vm.run(0xB2FC7C)
                    vm.word(STACK,1-predicate) # exact inversion/stack ABI already exercised by caller-window tests
                    vm.boundaries={0xBDF3E2:lambda peer:peer.ret(0)}
                    results.append(vm.run(0xBD193E,ARG,state,4,0))
                    self.assertIn(0x554D54,vm.trace)
                base=max(1000//rate,8)
                self.assertEqual(results,[max(base,33) if ident==0xC123 else base,base])
        # External IPC transport/notification scheduling is intentionally not simulated.

    def test_ap_spot_boost_stock_product_gate(self):
        raw=builder.STOCK_AP.read_bytes()
        vm=AP(raw)
        # 21 product table indices from native feature_manager::update_product_model.
        count=0
        for product in range(21):
            gate=struct.unpack_from('<I',raw,0x348C520+4*product)[0]
            self.assertIn(gate,(0,1))
            for enum,rate in enumerate((120,60,30,20,15,10,5)):
                output=vm.spot_boost(enum,product)
                self.assertEqual(output,b"\xa5"*8+bytes([rate if gate==0 else 0])+b"\xa5"*23)
                self.assertIn(0x1901F0C,vm.trace)
                count+=1
        print(f"AP native Spot Boost mapping/product gate: {count} cases; no AP patch")


if __name__ == "__main__":
    unittest.main(verbosity=2)
