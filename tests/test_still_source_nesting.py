"""Source-only AP replay of nested native formatter calls; no factory code."""
import struct
import tempfile
import unittest
from pathlib import Path

from test_photo_look_apply import APWithCP, ap, cp, set_still_source_carriers


class StillSourceNesting(unittest.TestCase):
    def test_same_address_veto_until_outer_return(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = ap.m1.make_valid_look()
            h = APWithCP(*ap.parse_ap_elf(ap.build_ap_m3_elf(root)), 0x10000000,
                         {"look.json": ap.m1.look_v2.encode(doc)})
            h.peer = cp.CpUnicornHarness(*cp.inspect_elf(cp.build_cp_elf(root)), synthetic_gamma=True)
            # Source links skip the release pair stamper. Match the AP fixture's
            # identity only for a blank CP, leaving the real RPC check in place.
            ident = h.peer.syms['a9clut_cp_build_id']
            if bytes(h.peer.mu.mem_read(ident, 16)) == bytes(16):
                h.peer.mu.mem_write(ident, h.fixture_cp_id)
            h.peer.call(h.peer.syms["a9clut_cp_boot_init"])
            assert h.request(ap.REQ_SCAN) == h.request(ap.REQ_IMPORT, 0, 0) == h.request(ap.REQ_PREVIEW, 0) == 0

            mu, regs = h.mu, ap.A64
            seq = 0x57210395
            src, other, out = (h.scratch + i for i in (0x18000, 0x1a000, 0x6200))
            data = bytearray(0xd88)
            struct.pack_into('<I', data, 0, seq)
            struct.pack_into('<I', data, 0x67c, 1)  # ordinary color space selector
            data = bytes(data)
            mu.mem_write(src, data)
            mu.mem_write(other, data)
            lock = h.bias + h.syms["still_lock"]
            entry = h.bias + h.syms["a9clut_enter_still_settings"]
            inner = h.bias + h.syms["clut_orig_still_batch_entry"]
            if not any(lo <= inner <= hi for lo, hi, _ in mu.mem_regions()):
                mu.mem_map(inner & ~0xfff, 0x1000)
            mu.mem_write(inner, bytes.fromhex("c0035fd6"))  # stub formatter returns
            expected = struct.pack("<Q4I32s", 1, seq, 1, 0, 100,
                                   bytes.fromhex(doc["payload_sha256"]))
            sentinel = b"\xab" * (len(expected) + 8)
            traffic = list(h.rpc_log), len(h.registered_jobs), dict(h.internal_fs)
            initial_top = h.stack_top
            parked = []
            entering = False

            def stop_at_formatter(machine, *_):
                if entering:
                    machine.emu_stop()

            mu.hook_add(ap.uc.UC_HOOK_CODE, stop_at_formatter, begin=inner, end=inner)

            def set_lock(busy):
                mu.mem_write(lock, struct.pack("<I", int(busy)))

            def observe(pointer, accepted, reason=None):
                mu.mem_write(out - 4, sentinel)
                self.assertEqual(h.call("a9clut_ap_still_identity", pointer, seq, out),
                                 accepted, reason)
                self.assertEqual(bytes(mu.mem_read(out - 4, len(sentinel))),
                                 sentinel[:4] + expected + sentinel[-4:] if accepted else sentinel)

            def enter(pointer, *, source_gate=0, outer=None, carrier=None):
                nonlocal entering
                set_still_source_carriers(h, source_gate=source_gate, outer=outer, carrier=carrier)
                for reg, value in ((regs.UC_ARM64_REG_SP, h.stack_top - 0x400),
                                   (regs.UC_ARM64_REG_X0, pointer), (regs.UC_ARM64_REG_X1, 0),
                                   (regs.UC_ARM64_REG_X30, h.ret_sentinel)):
                    mu.reg_write(reg, value)
                entering = True
                try:
                    mu.emu_start(entry, h.ret_sentinel, count=5000)
                finally:
                    entering = False
                self.assertEqual(mu.reg_read(regs.UC_ARM64_REG_PC), inner)
                parked.append(mu.context_save())
                h.stack_top -= 0x2000

            def leave():
                h.stack_top += 0x2000
                mu.context_restore(parked.pop())
                mu.emu_start(inner, h.ret_sentinel, count=5000)
                self.assertEqual(mu.reg_read(regs.UC_ARM64_REG_PC), h.ret_sentinel)

            def check_nesting(collision_under_lock):
                enter(src)
                observe(src, 1)
                set_lock(True)
                observe(src, 0)  # lookup contention alone must not veto
                set_lock(False)
                observe(src, 1)
                if collision_under_lock:
                    set_lock(True)
                enter(src, source_gate=1)
                set_lock(False)
                observe(src, 0)
                for _ in range(2):  # tag that discards the pointer re-registers here
                    enter(src)
                    observe(src, 0, "nested reuse published a second owner")
                enter(other)
                observe(other, 1)  # a collision does not veto another address
                leave()
                for _ in range(3):
                    leave()
                    observe(src, 0)
                set_lock(True)
                leave()  # owning return cannot wait on the short lock
                set_lock(False)
                observe(src, 0)
                enter(src)  # same address and sequence, now a fresh invocation
                observe(src, 1)
                leave()
                observe(src, 0)
                self.assertEqual(h.stack_top, initial_top)

            for collision_under_lock in (False, True):
                with self.subTest(collision_under_lock=collision_under_lock):
                    try:
                        check_nesting(collision_under_lock)
                    finally:
                        set_lock(False)
                        while parked:
                            leave()
            enter(src, source_gate=1)
            observe(src, 0)
            leave()
            enter(src, source_gate=1, carrier=0)
            observe(src, 0)
            leave()
            self.assertEqual((h.rpc_log, len(h.registered_jobs), h.internal_fs), traffic)


if __name__ == "__main__":
    unittest.main(verbosity=2)
