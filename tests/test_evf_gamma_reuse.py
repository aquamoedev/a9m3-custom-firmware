"""Replay the stock A9M3 4.00 ordinary EVF Gamma cache decision in RAM.

The menu byte is a test input, outside the native parameter packet. The
authored live Y arrays seed the cache; this does not emulate the menu, a
Gamma rebuild, or anything downstream of the slot index write.
"""

import hashlib
import json
import struct
import unittest
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm


ROOT = Path(__file__).resolve().parents[1]
STOCK = (
    ROOT.parent / "unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image"
    / "dev/nflasha8_unpacked/cpapp-b.bin"
)
STOCK_SHA = "5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe"
LOOKS = (
    ("acros", "ffd83376abc31fcbe1d67241064db69af0f36e631ea81e4b0dd3ea6c5eda3dff"),
    ("velvia", "1622a5110557acfd83de60d9069f23c1b412e4173491622af7ab7be56b272baa"),
)

BASE, PAGE = 0x108000, 0x1000
PARAMS, ACTIVE = 0x020592B0, 0x0205BFAC
SNAPSHOT, COMPARE_CALLBACK = PARAMS + 0x30, 0x0205E464
DIRTY = 0x01BD413D
SLOTS, STRIDE = (0x02059FF0, 0x0205AA84), 0xA94
READY, META, GAMMA, Y = 0x120, 0x18, 0x1AC, 0x40C
META_SIZE, GAMMA_SIZE, Y_SIZE = 0x28, 0x47C, 129 * 4
RAM, PACKET, MENU, RETURN = 0x04100000, 0x04100100, 0x04100200, 0x04100300
REBUILD_CALL, READY_STORE, AFTER_READY = 0xB6E94C, 0xB6E9A0, 0xB6E9A4
AFTER_PUBLISH = 0xB6EA14
# Only these IDA-checked paths may execute. The aligned copy is native ARM;
# the comparison, slot logic and companion copy are native Thumb.
CODE = (
    (0xB6E7EC, 0xB6E808), (0xB70D9C, 0xB70DE4),
    (0xB70224, 0xB703C0), (0xB6E902, AFTER_READY),
    (0x6750C0, 0x675178), (0xB6E9F0, AFTER_PUBLISH),
)


class Replay:
    def __init__(self, stock):
        self.mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        self.mu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        pages = {addr & -PAGE for start, end in CODE for addr in (start, end - 1)}
        for page in pages:
            self.mu.mem_map(page, PAGE)
            self.mu.mem_write(page, stock[page - BASE:page - BASE + PAGE])
            self.mu.mem_protect(page, PAGE, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        for page, size in (
            (0x02059000, 3 * PAGE), (0x0205E000, PAGE), (0x01B76000, PAGE),
            (0x01BD4000, PAGE), (0x01AB8000, PAGE), (RAM, PAGE),
        ):
            self.mu.mem_map(page, size, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        self.mu.hook_add(uc.UC_HOOK_CODE, self.trace)
        self.mu.mem_write(COMPARE_CALLBACK, struct.pack("<I", 0xB70225))
        self.mu.mem_write(PACKET + 4, struct.pack("<I", 123))
        # Establish the native cached-input layout by running its real updater.
        if self.run(0xB6E7EC, RETURN, PACKET) != RETURN or self.read(PARAMS, 1) != b"\1":
            raise AssertionError("native comparator did not establish the input snapshot")

    def trace(self, mu, pc, size, _):
        if not any(start <= pc and pc + size <= end for start, end in CODE):
            raise AssertionError(f"left audited replay at {pc:#x}")
        if pc == REBUILD_CALL:
            mu.emu_stop()  # Observe arguments at the call; do not run rebuild.
        if pc == READY_STORE:
            slot = mu.reg_read(arm.UC_ARM_REG_R4)
            self.ready_observation = (
                slot, self.read(slot + READY, 1), self.outputs(slot), self.read(ACTIVE, 1)
            )

    def read(self, addr, size):
        return bytes(self.mu.mem_read(addr, size))

    def outputs(self, slot):
        return self.read(slot + GAMMA, GAMMA_SIZE), self.read(slot + META, META_SIZE)

    def run(self, start, end, arg=0):
        self.ready_observation = None
        self.mu.reg_write(arm.UC_ARM_REG_SP, RAM + 0xF00)
        self.mu.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        self.mu.reg_write(arm.UC_ARM_REG_R0, arg)
        self.mu.emu_start(start | 1, end, count=2000)
        return self.mu.reg_read(arm.UC_ARM_REG_PC)

    def seed(self, active, ys):
        self.mu.mem_write(ACTIVE, bytes([active]))
        self.mu.mem_write(SLOTS[0] - 4, b"LEFT")
        self.mu.mem_write(SLOTS[1] + STRIDE, b"RGHT")
        for idx, slot in enumerate(SLOTS):
            source = idx == active
            self.mu.mem_write(slot, bytes([0xAD if source else 0x57]) * STRIDE)
            self.mu.mem_write(slot + Y, ys[0 if source else 1])
            self.mu.mem_write(slot + READY, bytes([source]))

    def banks(self):
        return tuple(self.read(slot, STRIDE) for slot in SLOTS)

    def guards(self):
        return self.read(SLOTS[0] - 4, 4), self.read(SLOTS[1] + STRIDE, 4)


class TestEvfGammaReuse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = [ROOT / "build/a7m4-public-looks" / f"filters_fuji_{name}.json"
                 for name, _ in LOOKS]
        if not all(path.is_file() for path in [STOCK, *paths]):
            raise unittest.SkipTest("requires local stock A9 CP and the existing public look fixtures")
        cls.stock = STOCK.read_bytes()
        if hashlib.sha256(cls.stock).hexdigest() != STOCK_SHA:
            raise AssertionError("unexpected stock CP SHA-256")
        cls.ys = []
        for path, (_, digest) in zip(paths, LOOKS, strict=True):
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise AssertionError(f"unexpected fixture SHA-256: {path.name}")
            record = json.loads(data)["parameters"]["live"]["gamma"]["records"][0]
            cls.ys.append(bytes(record[:Y_SIZE]))
        if not all(len(y) == Y_SIZE for y in cls.ys) or cls.ys[0] == cls.ys[1]:
            raise AssertionError("fixtures must have distinct complete live Y arrays")

    def test_menu_only_change_reuses_old_gamma_and_publishes_separately(self):
        for choice in (b"B", b"-"):  # Velvia or Off
            for active in (0, 1):
                with self.subTest(menu=choice, active=active):
                    self.check_reuse(choice, active)

    def check_reuse(self, choice, active):
        vm = Replay(self.stock)
        vm.seed(active, self.ys)
        src, dst = SLOTS[active], SLOTS[active ^ 1]
        before = vm.banks()
        stock_inputs = vm.read(PACKET, 0x40), vm.read(SNAPSHOT, 0x40)
        vm.mu.mem_write(MENU, b"A")
        self.assertEqual(vm.run(0xB6E7EC, RETURN, PACKET), RETURN)
        self.assertEqual(vm.read(PARAMS, 1), b"\0")
        vm.mu.mem_write(MENU, choice)
        self.assertEqual(vm.run(0xB6E7EC, RETURN, PACKET), RETURN)
        self.assertEqual(vm.read(PARAMS, 1), b"\0")
        self.assertEqual((vm.read(PACKET, 0x40), vm.read(SNAPSHOT, 0x40)), stock_inputs)
        self.assertEqual(vm.read(MENU, 1), choice)
        self.assertEqual(vm.read(dst + Y, Y_SIZE), self.ys[1])
        self.assertEqual(vm.run(0xB6E902, AFTER_READY), AFTER_READY)

        expected = bytearray(before[active ^ 1])
        expected[GAMMA:GAMMA + GAMMA_SIZE], expected[META:META + META_SIZE] = vm.outputs(src)
        expected[READY] = 1
        self.assertEqual(vm.ready_observation, (dst, b"\0", vm.outputs(src), bytes([active])))
        self.assertEqual(vm.read(src, STRIDE), before[active])
        self.assertEqual(vm.read(dst, STRIDE), expected)
        self.assertEqual(vm.read(dst + Y, Y_SIZE), self.ys[0])
        self.assertEqual(vm.guards(), (b"LEFT", b"RGHT"))
        self.assertEqual(vm.read(ACTIVE, 1), bytes([active]))

        # Separate entry, with native commit bit set; stop before its callback.
        banks_after_ready = vm.banks()
        vm.mu.mem_write(RAM + 0x240, b"\1")
        self.assertEqual(vm.run(0xB6E9F0, AFTER_PUBLISH, RAM + 0x240), AFTER_PUBLISH)
        self.assertEqual(vm.read(ACTIVE, 1), bytes([active ^ 1]))
        self.assertEqual(vm.banks(), banks_after_ready)
        self.assertEqual(vm.guards(), (b"LEFT", b"RGHT"))

    def test_native_dirty_flag_calls_rebuild_before_copy_or_ready(self):
        for active in (0, 1):
            with self.subTest(active=active):
                vm = Replay(self.stock)
                vm.seed(active, self.ys)
                before = vm.banks()
                vm.mu.mem_write(DIRTY, b"\1")
                self.assertEqual(vm.run(0xB6E7EC, RETURN, PACKET), RETURN)
                self.assertEqual(vm.read(PARAMS, 1), b"\1")
                self.assertEqual(vm.run(0xB6E902, AFTER_READY), REBUILD_CALL)
                self.assertEqual(
                    tuple(vm.mu.reg_read(r) for r in (
                        arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1,
                        arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3,
                    )),
                    (0, PARAMS + 0x2C, SLOTS[active ^ 1], SLOTS[active ^ 1] + GAMMA),
                )
                self.assertIsNone(vm.ready_observation)
                self.assertEqual(vm.banks(), before)
                self.assertEqual(vm.guards(), (b"LEFT", b"RGHT"))
                self.assertEqual(vm.read(ACTIVE, 1), bytes([active]))


if __name__ == "__main__":
    unittest.main()
