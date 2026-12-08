"""Replay the stock A9M3 4.00 PQD request selectors in RAM.

Run with Unicorn: python -B tests/factory_photo_gamma_request.py

The request bytes, cfg+4, cfg+0x28=3, internal mode 0, zeroed runtime
state and direct-copy flag are fixture inputs. cm=1 and cm=0 are the
photo and EVF contexts at the shared selector, not full task replays.

Native execution: B703C0/B70414 configure the request, 482E54 through
482ECE computes the rows/column, and 482F44 through the stop at 48365C
looks up and copies the stock Y samples. For out-of-range columns stop
at the diagnostic tail branch, after the native fallback store.
For null entries only, the two calls to the diagnostic routine return without
logging. The row/column decision, fallback pointer and copies execute normally.
No scheduler, subsequent overrides, or JPEG/EVF pixel output is tested.
"""

from hashlib import sha256
from pathlib import Path
from struct import pack, unpack

import unicorn as uc
from unicorn import arm_const as arm


STOCK = (Path(__file__).resolve().parents[2]
         / "unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin")
STOCK_SHA = "5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe"
BASE, TABLE = 0x108000, 0x13B94A8
STACK, CFG, INPUT, WORK, RETURN = 0x4100800, 0x4101000, 0x4101800, 0x4102000, 0x4103000
ROW0_FIRST, ROW0_LAST, ROW10_LAST = 0x109ECA4, 0x109EEE4, 0x109FEA4
DIAGNOSTIC = 0xBDF3E2


class PhotoGammaRequest:
    def __init__(self):
        stock = STOCK.read_bytes()
        digest = sha256(stock).hexdigest()
        if digest != STOCK_SHA:
            raise ValueError(f"expected original 4.00 CP image, got SHA-256 {digest}")
        self.mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        self.mu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        for addr, size, executable in (
            (0x482000, 0x2000, True),
            (0xB70000, 0x1000, True),
            (0x675000, 0x2000, True),
            (0x109E000, 0x3000, False),
            (TABLE & -0x1000, 0x1000, False),
        ):
            self.mu.mem_map(addr, size)
            self.mu.mem_write(addr, stock[addr - BASE:addr - BASE + size])
            self.mu.mem_protect(addr, size, uc.UC_PROT_READ | (uc.UC_PROT_EXEC if executable else 0))
        self.mu.mem_map(STACK & -0x1000, 0x4000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        self.trace = []
        self.logs = []
        self.mu.mem_map(DIAGNOSTIC & -0x1000, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        self.mu.hook_add(uc.UC_HOOK_CODE, self.observe)

    def observe(self, vm, pc, _size, _data):
        if pc == DIAGNOSTIC:
            lr = vm.reg_read(arm.UC_ARM_REG_LR)
            assert lr in (0x482F91, 0x482FBF)
            self.logs.append((lr, *(vm.reg_read(r) for r in (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1,
                                                             arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3))))
            vm.reg_write(arm.UC_ARM_REG_R0, 0xdeadbeef)
            vm.reg_write(arm.UC_ARM_REG_PC, lr)
        elif pc == 0x482C20:
            self.trace.append(("selector-r1", vm.reg_read(arm.UC_ARM_REG_R1)))
        elif pc == 0x482FBE:
            self.trace.append(("lookup-r6", vm.reg_read(arm.UC_ARM_REG_R6)))
        elif pc == 0x482FEE:
            self.trace.append(("direct", 1))

    def run(self, entry, stop=RETURN, **regs):
        for name, value in dict(sp=STACK, lr=RETURN | 1, **regs).items():
            self.mu.reg_write(getattr(arm, "UC_ARM_REG_" + name.upper()), value)
        self.mu.emu_start(entry | 1, stop, count=12000)
        assert self.mu.reg_read(arm.UC_ARM_REG_PC) == stop, hex(entry)

    def word(self, addr):
        return unpack("<I", self.mu.mem_read(addr, 4))[0]

    def byte(self, addr):
        return self.mu.mem_read(addr, 1)[0]

    def replay(self, cm, cfg4, cfg2c, enabled, requested, expected, *, empty=False):
        selector, row, column, record, tail = expected
        self.trace.clear()
        self.logs.clear()
        self.mu.mem_write(CFG, bytes(0x40))
        self.mu.mem_write(WORK, bytes(0x480))
        self.mu.mem_write(INPUT, bytes((1, cfg2c, enabled, requested)))
        # 0xB703F8 is the tail branch to the logger. The fallback STRB at
        # 0xB703E4 must execute; the diagnostic itself is outside this replay.
        self.run(0xB703C0, 0xB703F8 if requested >= 7 else RETURN, r0=INPUT, r1=CFG)
        assert tuple(self.byte(CFG + off) for off in (6, 0x2C, 0x3B, 0x3A)) == (
            1, cfg2c, enabled, min(requested, 6)
        )
        self.mu.mem_write(INPUT, pack("<III", 1, 0xFF, 0x5AA5))
        self.run(0xB70414, r0=INPUT, r1=CFG)
        assert tuple(self.byte(CFG + off) for off in (0x34, 0x3C, 0x3D, 0x3E)) == (1, 1, 0xA5, 0x5A)
        assert self.word(CFG) == 0 and self.word(CFG + 0x0C) == 0xFF
        self.mu.mem_write(CFG + 4, bytes((cfg4,)))
        self.mu.mem_write(CFG + 0x28, pack("<I", 3))
        self.run(0x482E54, 0x482ED0, r0=cm, r1=CFG, r2=WORK + 0x10, r3=INPUT)
        assert self.trace == [("selector-r1", selector)], self.trace
        assert (self.word(WORK + 0x10), self.word(WORK + 0x14), self.byte(WORK + 0x18)) == (
            row, row, column
        )
        assert self.word(TABLE + 28 * row + 4 * column) == (0 if empty else record)
        # Separate slice: neutral metadata stub, without 482ED0 onward
        # (which builds metadata and may apply a runtime override).
        self.mu.mem_write(INPUT, bytes(16))
        self.run(0x482F44, 0x48365C, r0=cm, r1=CFG, r2=WORK, r3=INPUT)
        assert self.trace == [("selector-r1", selector), ("lookup-r6", record), ("direct", 1)]
        assert self.mu.mem_read(WORK + 0x25C, 129 * 4) == self.mu.mem_read(record, 129 * 4)
        assert self.word(WORK + 0x25C + 128 * 4) == tail
        assert self.logs == ([(lr,0x123CD75,0x123CDB6,row,column) for lr in (0x482F91,0x482FBF)] if empty else [])
        assert (self.word(WORK + 0x10), self.word(WORK + 0x14), self.byte(WORK + 0x18)) == (row,row,column)
        return self.trace[0][1], row, column


def main():
    vm = PhotoGammaRequest()
    print(f"[PASS] original CP SHA-256 {STOCK_SHA}")
    defaults = (0, 0, 6, ROW0_LAST, 130946)
    alternate = (1, 10, 6, ROW10_LAST, 122368)
    # R1 is measured at 482C20. In B70098 both 0xBF18 halfwords are
    # IT NE: R1 == 1 iff cfg+4 != 0 and cfg+0x2C != 1, for either cm.
    for cm in (1, 0):
        for cfg4, cfg2c, expected in (
            (0, 0, defaults), (0, 1, defaults),
            (1, 0, alternate), (1, 1, defaults),
        ):
            r1, row, col = vm.replay(cm, cfg4, cfg2c, 0, 0, expected)
            print(f"[PASS] cm={cm} cfg+4={cfg4} cfg+0x2C={cfg2c}: R1={r1}, row={row}, col={col}")

    for col in range(7):
        expected = (0, 0, col, ROW0_FIRST, 131001) if col < 6 else defaults
        vm.replay(1, 1, 1, 1, col, expected)
    for requested in (7, 255):
        vm.replay(1, 1, 1, 1, requested, defaults)
    for col in range(6):
        vm.replay(1, 1, 0, 1, col, (1, 10, col, ROW0_LAST, 130946), empty=True)
    print("[PASS] six empty photo entries keep requested row/column but use row 0/6 Y; logging stubbed")
    print("[PASS] photo row 0 columns 0..6: columns 0..5 share a record; column 6 differs")
    print("[PASS] column inputs 7 and 255 clamp to 6; all cases verify config writes and 129 stock Y samples")


if __name__ == "__main__":
    main()
