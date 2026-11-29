"""Replay native still-color copy and read two task blocks in reverse order.

The task allocations, request number, refresh state and later scheduling
are inputs. No AP recipe is assigned to either task by this harness.
"""
import hashlib
import struct

import unicorn as uc
from unicorn import arm_const as arm

from factory_still_refresh_origin import (
    BASE, HANDOFF, PAYLOAD, PAYLOAD_BYTES, SOURCE, STOCK, TASK, StillRefresh, make_settings,
)

MODE = 0x01B030BD
EXT_INFO = 0x02137E48
# Source and destination offsets relative to P and task+0x20; native widths.
DIRECT = ((0xAEC, 0x118, 4), (0xAF0, 0x11C, 1), (0xAF4, 0x11D, 1),
          (0xE62, 0x1DD, 1), (0xE63, 0x1DE, 1), (0xE64, 0x1DF, 1))


class TaskHandoff(StillRefresh):
    copy = (0x4BE974, 0x4BEF9E)
    develop = ((0x257EF0, 0x257EF4), (0x258062, 0x258136))
    ext_tone = (0x3578C6, 0x3578DE)
    ranges = ((HANDOFF, HANDOFF + 4), copy, *develop, ext_tone)

    def __init__(self):
        super().__init__(STOCK)
        self._map(MODE, 1)
        with STOCK.open("rb") as f:
            for start, end in (self.ranges[0], (self.copy[0], 0x4BEFC0), *self.develop, self.ext_tone):
                self._map(start, end - start)
                f.seek(start - BASE)
                data = f.read(end - start)
                if end == 0x4BEFC0:
                    assert hashlib.sha256(data).hexdigest() == (
                        "4fda785df00a70c9095a61a25a01c778e5cbcd2175ff5d33e64fcc177ab072a0")
                if start == self.ext_tone[0]:
                    assert hashlib.sha256(data).hexdigest() == (
                        "e76d365a55c634618ee0ddec68a864c00c3e69793a524e996973544e5b3bb8e8")
                self.vm.mem_write(start, data)

    def extinfo_tone(self, source):
        # The fixed output address is factory verified. The input pointer is
        # supplied independently: its true producing object is unknown.
        self._map(EXT_INFO, 0x500)
        self._slice(*self.ext_tone, R0=source, R10=EXT_INFO)
        return self._read(EXT_INFO + 0x489, 3)

    def _instruction(self, vm, addr, size, context):
        if any(lo <= addr and addr + size <= hi for lo, hi in self.ranges):
            return
        super()._instruction(vm, addr, size, context)

    def copy_colors(self, seq, refresh, task, *, before_copy=None):
        self.run_refresh(seq, refresh, task=task)
        assert self.vm.reg_read(arm.UC_ARM_REG_PC) == HANDOFF
        if before_copy:
            before_copy(self)
        # Start on the actual BL with live registers and stop at its return PC.
        reads = []
        h = self.vm.hook_add(uc.UC_HOOK_MEM_READ, lambda _, access, addr, size, val, data:
                             reads.append((addr - PAYLOAD, size)),
                             begin=PAYLOAD, end=PAYLOAD + PAYLOAD_BYTES - 1)
        try:
            self.vm.emu_start(HANDOFF | 1, HANDOFF + 4, count=4096)
        finally:
            self.vm.hook_del(h)
        assert self.vm.reg_read(arm.UC_ARM_REG_PC) == HANDOFF + 4
        for src, dst, width in DIRECT:
            assert (src, width) in reads
            assert self._read(task + 0x20 + dst, width) == self._read(PAYLOAD + src, width)
        assert not any(lo < 0xAF4 and lo + size > 0xAF1 for lo, size in reads)

    def read_develop(self, task):
        obj = 0x04504000
        self._map(obj, 0x400)
        self.vm.mem_write(obj, bytes([0xEE]) * 0x400)
        self._slice(*self.develop[0], R0=obj, R4=task + 0x20)
        reads = []
        h = self.vm.hook_add(uc.UC_HOOK_MEM_READ,
                             lambda _, access, addr, size, val, data: reads.append((addr,size)))
        try:
            self._slice(*self.develop[1])
        finally:
            self.vm.hook_del(h)
        for off, width in ((0x138, 4), (0x13C, 1), (0x13D, 1), (0x144, 4)):
            assert (task + off, width) in reads
        return tuple(self._read(obj + off, 1)[0] for off in (0x2E, 0x33, 0x30, 0x34))


def exercise(*, full):
    vm = TaskHandoff()
    seq = 37
    colors = [(0, 9, 2, 3, 4, 7, 5, 3, 8), (1, 2, 8, 7, 6, 4, 6, 5, 2)]
    spaces = (0, 1)
    params = []
    for i, values in enumerate(colors):
        raw = bytearray(make_settings(bytes(PAYLOAD_BYTES), values, 17 + i))
        struct.pack_into("<I", raw, 0xAFC, spaces[i])
        params.append(bytes(raw))
    tasks = (TASK, TASK + 0x6900)
    vm.stage(params[0])
    vm.publish(seq)
    vm.copy_colors(seq, 0, tasks[0])
    vm.stage(params[1])
    if full:
        vm.mode_copy(0, 0)
    vm.copy_colors(seq, 0 if full else 1, tasks[1])
    expected_space = spaces[1] if full else spaces[0]
    assert vm._read(PAYLOAD + 0xAFC, 4) == struct.pack("<I", expected_space)
    assert vm._read(SOURCE + 0xAFC, 4) == struct.pack("<I", spaces[1])
    # Overwrite both shared sources via the already checked stock full-copy path.
    third = make_settings(bytes(PAYLOAD_BYTES), (0, 0, 0, 0, 0, 0, 4, 3, 1), 81)
    vm.stage(third)
    vm.mode_copy(0, 0)
    assert vm._read(SOURCE, PAYLOAD_BYTES) == vm._read(PAYLOAD, PAYLOAD_BYTES) == third
    for i in (1, 0):
        m, contrast, _, _, _, saturation, *_ = colors[i]
        for (src, dst, width) in DIRECT:
            assert vm._read(tasks[i] + 0x20 + dst, width) == params[i][src:src + width]
        observed = vm.read_develop(tasks[i])
        assert observed == (m, contrast, saturation, expected_space if i else spaces[0]), (i, observed)
    print(f"PASS: {'full copy' if full else 'color refresh'}; second task reads B mode/contrast/"
          f"saturation with color space {expected_space}; first task still reads A in reverse order")


def compare_init():
    vm = TaskHandoff()
    seq = 37
    base = make_settings(bytes(PAYLOAD_BYTES), (0, 2, 2, 2, 2, 2, 4, 3, 1), 17)
    vm.stage(base)
    vm.publish(seq)
    def output(raw):
        vm.stage(raw)
        vm.mode_copy(0, 0)
        vm.vm.mem_write(TASK + 0x20, b"\xa5" * 0x200)
        vm.copy_colors(seq, 0, TASK)
        return vm._read(TASK + 0x20, 0x200)
    original = output(base)
    raw = bytearray(base)
    raw[0xAF1:0xAF4] = bytes((7, 8, 1))
    assert output(raw) == original
    # Six positive controls: each change must survive at its native destination.
    for src, dst, width in DIRECT:
        raw = bytearray(base)
        raw[src] += 1
        changed = output(raw)
        assert changed[dst:dst + width] != original[dst:dst + width]
    print("PASS: only altering highlights/shadows/fade gives identical 512 task bytes; "
          "all six directly copied fields pass individual positive controls")


def compare_extinfo():
    vm = TaskHandoff()
    # Two distinct input objects, one factory destination retained between calls.
    for source, values in ((TASK, (-7, 4, 1)), (TASK+0x1000, (3, -5, 8))):
        vm.vm.mem_write(source+0xaf1, struct.pack("<bbB", *values))
        assert vm.extinfo_tone(source) == struct.pack("<bbB", *values)
    assert vm._read(TASK+0xaf1,3) == struct.pack("<bbB",-7,4,1)
    print("PASS: distinct inputs overwrite the same extended-info tone bytes; first input unchanged")


if __name__ == "__main__":
    compare_init()
    compare_extinfo()
    for full in (False, True):
        exercise(full=full)
