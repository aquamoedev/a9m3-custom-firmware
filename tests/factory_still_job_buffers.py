"""A9M3 4.00 CP: separate native observations on one ordinary task layout.

The fixture supplies task/resource bindings and the CAM_DEV virtual method's
return value for the post-start log. No device start or ISP is simulated. A parameter write
destination and an encoder input observed here are not an end-to-end binding.
"""

import argparse
import hashlib
import struct
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
from unicorn import arm_const as arm


VA_BASE = 0x108000
CP_SHA = "5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe"
STOCK = (Path(__file__).resolve().parents[2] / "unpacked/a9m3_fw"
         / "firmware.tar_unpacked/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin")
# Half-open ranges with SHA-256 from the stock CP IDA database.
RANGES = (
    (0x4CAD58, 0x4CAD5E, "7419f967dc016914445b7da2be2f74a7e767de7272e5132bcd11e47923fbfc14"),
    (0x4DB422, 0x4DB458, "0489b0d8676d7a3b950fabc8e9d4dfaf9c939096dff33a1f8b11c52ba53a78f7"),
    (0x4DC32C, 0x4DC332, "dd27905ec40c3a3c46d9bc6d28d19d3e3d959ad3d0ea8c8171b9aa8e8438e0c7"),
    (0x4DC338, 0x4DC342, "e45b30729676c9ddef97fb842870e300c9eb44b056bdf9ad37354f7ec30ecbc0"),
    (0x7D00C0, 0x7D00D2, "a083aea34c160b6c038ad72d2bec94d993525d77dbfac43aea2e10358ba65e49"),
    (0x7D1890, 0x7D18BA, "9ae16f1f58479be01522c1c61686a0a150ceb4e436c2c741ff4efbcfb95b7173"),
    (0xB78B70, 0xB78B82, "652b1a70728e2377a614d29808e98917353d94f1b1eb890a5f7e9b569a3615c6"),
    (0xBB5436, 0xBB543A, "7429bce476d9c3761dace355cb0bee96abdd308c1f50d9290f4d47c54dc48fd1"),
)

TASK, STACK = 0x04000000, 0x04009000
CAM = 0x0400A000
CONTEXT = CAM + 0x140
BANK0, BANK2 = 0x04100000, 0x04110000
MAIN0, MAIN1, SCN = 0x0400B000, 0x0400B040, 0x0400B080
HANDLE, CALLER, LOOKUP = 0x1234, 0x2345, 0x3456


class Replay:
    ranges = RANGES

    def __init__(self, path):
        image = path.read_bytes()
        digest = hashlib.sha256(image).hexdigest()
        if digest != CP_SHA:
            raise ValueError(f"stock CP SHA-256 mismatch: {digest}")
        self.vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.pages = set()
        for lo, hi, expected in self.ranges:
            first, limit = lo - VA_BASE, hi - VA_BASE
            if not 0 <= first < limit <= len(image):
                raise ValueError(f"range outside CP file: {lo:#x}..{hi:#x}")
            data = image[first:limit]
            if expected is not None and hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"range disagrees with IDA: {lo:#x}..{hi:#x}")
            self.map(lo, hi - lo)
            self.vm.mem_write(lo, data)
        self.map(TASK, 0xC000)
        self.vm.hook_add(UC_HOOK_CODE, self.check_pc)

    def map(self, address, size=1):
        for page in range(address & ~0xFFF, (address + size + 0xFFF) & ~0xFFF, 0x1000):
            if page not in self.pages:
                self.vm.mem_map(page, 0x1000)
                self.pages.add(page)

    def check_pc(self, vm, address, size, _data):
        if address == self.stop:
            vm.emu_stop()
        elif not any(lo <= address and address + size <= hi for lo, hi, _ in self.ranges):
            raise RuntimeError(f"instruction outside verified ranges: {address:#x}")

    def run(self, start, stop, *, count=48, **regs):
        self.stop = stop
        self.map(stop)
        for name, value in regs.items():
            self.vm.reg_write(getattr(arm, f"UC_ARM_REG_{name.upper()}"), value)
        self.vm.emu_start(start | 1, 0, count=count)
        assert self.reg("pc") == stop, hex(self.reg("pc"))

    def reg(self, name):
        return self.vm.reg_read(getattr(arm, f"UC_ARM_REG_{name.upper()}"))

    def put(self, address, *values):
        self.vm.mem_write(address, struct.pack(f"<{len(values)}I", *values))

    def words(self, address, count):
        return struct.unpack(f"<{count}I", self.vm.mem_read(address, count * 4))

    def parameter_target(self):
        # Seed the already-initialized first color context from this task.
        context, = self.words(TASK + 0xC30, 1)
        self.run(0xB78B70, 0xB78B82, r10=context)
        return self.reg("r6")

    def start_log(self):
        # Skip device lookup and the actual start virtual call. The next
        # function conditionally logs the return value; it does not start ISP.
        self.run(0x4DB422, 0x4CAD28, r4=TASK, sp=STACK, r7=STACK + 0x100)
        cam, caller = self.reg("r1"), self.reg("r2")
        self.run(0x4CAD58, 0x7D008C, r4=cam)
        handle = self.reg("r0")
        self.run(0x7D00C0, 0x7D1890, r4=handle, r0=LOOKUP)
        self.map(self.reg("r0"))
        self.vm.mem_write(self.reg("r0"), bytes([1]))
        self.run(0x7D1890, 0x7D12D0)
        assert self.reg("r2") == 12
        log_words = self.words(self.reg("r1"), 3)
        opcode, log_argument = self.words(self.reg("sp"), 2)
        return cam, caller, opcode, log_argument, log_words

    def main_yc(self, resolved_descriptor):
        self.run(0x4DC32C, 0x4DC332, r4=TASK)
        handle = self.reg("r5")
        # Observe the real argument to the lookup. Supply the resolved
        # descriptor separately at the plane reader: the lookup is not run.
        self.run(0x4DC338, 0xBB53FE, sp=STACK, r0=0)
        assert self.reg("r0") == handle and handle != resolved_descriptor
        self.run(0xBB5436, 0xBB543A, r5=resolved_descriptor)
        return handle, self.reg("r0"), self.reg("r1")


def replay(path):
    vm = Replay(path)
    vm.put(TASK + 0xC30, CONTEXT)
    vm.put(TASK + 0x5CBC, CAM, CALLER)
    vm.put(TASK + 0x5BFC, SCN)
    # LDR at 0x4CAD58 uses +0x24. Keep +0x28 distinct.
    vm.put(CAM + 0x24, HANDLE, 0x4567)
    vm.put(CONTEXT + 0x224, BANK0, 0, 0, 0, BANK2)
    vm.put(SCN + 0x18, 0x06000000, 0x06010000)

    def observe(main_handle, main, y, c):
        vm.put(TASK + 0x5BF4, main_handle)
        vm.put(main + 0x18, y, c)
        bank, record, yc = vm.parameter_target(), vm.start_log(), vm.main_yc(main)
        assert bank == BANK0
        assert record == (CAM, CALLER, 0x011FDA51, 0, (0x20, HANDLE, LOOKUP)), record
        assert yc == (main_handle, y, c)
        print(f"task={TASK:#x} parameter_target={bank:#x} "
              f"start_log_words={tuple(hex(word) for word in record[-1])} "
              f"main_handle={yc[0]:#x} fixture_desc={main:#x} Y={yc[1]:#x} C={yc[2]:#x}")

    observe(0xa9000021, MAIN0, 0x05000000, 0x05010000)
    observe(0xa9000032, MAIN1, 0x05100000, 0x05110000)
    vm.put(CONTEXT + 0x660, 1)
    assert vm.parameter_target() == BANK2
    print("bank selector control: nonzero -> bank 2")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cp", type=Path, default=STOCK)
    replay(parser.parse_args().cp)
