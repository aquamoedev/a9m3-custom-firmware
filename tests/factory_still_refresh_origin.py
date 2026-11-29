"""Replay A9M3 4.00 CP still-color refresh up to the task parameter handoff.

Fixtures supply A/B settings (including their batch counts), an already-issued
capture ID, the value of the refresh state word, task RAM and the config getter
result. The factory publish wrapper/copy, task ID and flag writes, state and
snapshot getters, refresh branch, and handoff argument setup execute as ARM
instructions. No scheduler, AP packet receiver, or task consumer is simulated.
"""

import argparse
from pathlib import Path
import struct

from unicorn import arm_const as arm

from factory_capture_publication import (
    BASE, PAYLOAD, PAYLOAD_BYTES, SOURCE, STACK, STOCK, STOP,
    Capture, FactoryCapturePublication,
)


# These end-exclusive ranges were decoded with IDA MCP and compared against
# stock. The inherited constructor validates the full stock SHA-256 before
# these slices are read and loaded. Its existing ranges cover publish and
# the current-settings getter at 0x95B31A.
SET_TASK = 0x4C32CA
TASK_READY = 0x4C32E0
READ_STATE = 0xBA2904
READ_SNAPSHOT = 0xBA78BE
READ_CURRENT = 0x95B31A
REFRESH = 0xBA55D6
HANDOFF = 0xBA57F0  # Stop before BL 0x4BE974.
SLICES = (
    (SET_TASK, TASK_READY),
    (READ_STATE, 0xBA2910),
    (READ_SNAPSHOT, 0xBA78F4),
    (REFRESH, HANDOFF),
)

CAPTURE_REQUEST = 0x01AEE77C
REFRESH_STATE = 0x01AEDA0C
TASK = 0x04108000
TASK_ID = 0x5D0C
TASK_REFRESH = 0xC02
BATCH_COUNT = 0xEEC
COLOR = (
    ('mode', 0xAEC, 4),
    ('contrast', 0xAF0, 1),
    ('highlights', 0xAF2, 1),
    ('shadows', 0xAF1, 1),
    ('fade', 0xAF3, 1),
    ('saturation', 0xAF4, 1),
    ('sharpness', 0xE62, 1),
    ('sharpness_range', 0xE63, 1),
    ('clarity', 0xE64, 1),
)
COLOR_STORES = {
    0xBA57A8, 0xBA57B0, 0xBA57B8, 0xBA57C0, 0xBA57C8,
    0xBA57D0, 0xBA57D8, 0xBA57E0, 0xBA57E8,
}


def color(data):
    return tuple(int.from_bytes(data[pos:pos + size], 'little')
                 for _, pos, size in COLOR)


def make_settings(template, values, count):
    data = bytearray(template)
    for (_, pos, size), value in zip(COLOR, values, strict=True):
        data[pos:pos + size] = value.to_bytes(size, 'little')
    struct.pack_into('<I', data, BATCH_COUNT, count)
    return bytes(data)


class StillRefresh(FactoryCapturePublication):
    def __init__(self, stock):
        super().__init__(stock)
        with stock.open('rb') as f:
            for start, end in SLICES:
                f.seek(start - BASE)
                self._map(start, end - start)
                self.vm.mem_write(start, f.read(end - start))
        self._map(TASK, 0x6900)
        self._map(CAPTURE_REQUEST, 4)
        self._map(REFRESH_STATE, 4)
        self.executed = set()

    def _instruction(self, vm, addr, size, context):
        self.executed.add(addr)
        if any(start <= addr and addr + size <= end for start, end in SLICES):
            return
        super()._instruction(vm, addr, size, context)

    def _slice(self, start, stop, **registers):
        self.vm.reg_write(arm.UC_ARM_REG_SP, STACK + 0xFE0)
        self.vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        for reg, value in registers.items():
            self.vm.reg_write(getattr(arm, f'UC_ARM_REG_{reg}'), value)
        self.vm.emu_start(start | 1, stop, count=4096)
        assert self.vm.reg_read(arm.UC_ARM_REG_PC) == stop, hex(stop)

    def run_refresh(self, capture_id, refresh_state, *, task=TASK):
        self.executed.clear()
        self._map(task, 0x6900)
        self.vm.mem_write(CAPTURE_REQUEST, struct.pack('<I', capture_id))
        self.vm.mem_write(REFRESH_STATE, struct.pack('<I', refresh_state))
        self.vm.mem_write(task + TASK_ID, b'\x00' * 4)
        self.vm.mem_write(task + TASK_REFRESH, b'\xff')
        self._slice(SET_TASK, TASK_READY, R4=task, R8=CAPTURE_REQUEST, R9=TASK_ID)
        assert {READ_STATE, 0x4C32CE, 0x4C32DC} <= self.executed
        assert self._read(task + TASK_ID, 4) == struct.pack('<I', capture_id)
        assert self._read(task + TASK_REFRESH, 1) == bytes([bool(refresh_state)])

        self._slice(REFRESH, HANDOFF, R4=task)
        assert {READ_SNAPSHOT, 0xBA78EC, 0xBA55FC, 0xBA57EC} <= self.executed
        assert (self.executed & COLOR_STORES) == (COLOR_STORES if refresh_state else set())
        assert (READ_CURRENT in self.executed) == bool(refresh_state)
        assert self.vm.reg_read(arm.UC_ARM_REG_R0) == task + 0x20
        assert self.vm.reg_read(arm.UC_ARM_REG_R1) == PAYLOAD
        return self.capture()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', type=Path, default=STOCK)
    vm = StillRefresh(parser.parse_args().stock)
    a_id, a_count, b_count = 0x10203040, 17, 42
    a_values = (0x00, 1, 2, 3, 4, 5, 6, 3, 8)
    b_values = (0x14, 9, 8, 7, 6, 4, 3, 5, 2)
    a = make_settings(bytes([0x21]) * PAYLOAD_BYTES, a_values, a_count)
    # A second, unrelated changed byte makes it possible to detect a mistaken
    # whole-payload refresh as well as a mistaken update of the batch count.
    b_template = bytearray(a)
    b_template[0x800] ^= 0xFF
    b = make_settings(b_template, b_values, b_count)
    vm.stage(a)
    assert vm.publish(a_id).published == Capture(a_id, 1, a, 0)
    vm.stage(b)
    assert vm.capture() == Capture(a_id, 1, a, 0)

    print('[INPUT] snapshot=A, current=B; batch_count A=17 B=42')
    print('[FIELDS] ' + ', '.join(name for name, _, _ in COLOR))
    # A nonzero state with a zero low byte distinguishes boolean conversion
    # from copying the low byte into the task flag.
    for label, state, expected in (
        ('OFF', 0, a),
        ('ON', 0x100, make_settings(a, b_values, a_count)),
    ):
        result = vm.run_refresh(a_id, state)
        assert result == Capture(a_id, 1, expected, 0)
        assert vm._read(SOURCE, PAYLOAD_BYTES) == b
        count, = struct.unpack_from('<I', result.payload, BATCH_COUNT)
        values = color(result.payload)
        print(f'[PASS] {label} state={state:#x}: capture_id={result.capture_id:#010x}, '
              f'batch_count={count}, color=({values[0]:#04x}, '
              + ', '.join(map(str, values[1:])) + ')')
    print('[PASS] In this fixture ON changed the nine color fields; current B stayed unchanged')
    print('[PASS] Both branches passed the same snapshot payload to the task initializer')

    # The previous ON branch modified shared RAM. A distinct task may now
    # take the no-refresh branch after current settings have changed again.
    # Keep the CP wrapper, shared snapshot and original task memory alive.
    other = TASK + 0x6900
    c = make_settings(b, (0, 2, 1, 0, 1, 0, 4, 3, 1), 67)
    vm.stage(c)
    mixed = make_settings(a, b_values, a_count)
    assert vm.refresh(a_id, companion=1) == Capture(a_id, 1, mixed, 1)
    result = vm.run_refresh(a_id, 0, task=other)
    assert result == Capture(a_id, 1, mixed, 1)
    assert vm._read(SOURCE, PAYLOAD_BYTES) == c
    assert vm._read(TASK + TASK_REFRESH, 1) == b'\x01'
    assert vm._read(other + TASK_REFRESH, 1) == b'\x00'
    # The full-copy control can restore current colors at the very same
    # shared address. Reuse of the numeric request ID is a fixture input.
    vm.release(a_id)
    assert vm.publish(a_id).published == Capture(a_id, 1, c, 0)
    assert vm.run_refresh(a_id, 0, task=other) == Capture(a_id, 1, c, 0)
    print('[PASS] A second task without refresh receives B colors in the A snapshot; '
          'same-ID companion update does not restore A. Fresh full copy yields C.')

    # Control: equal native color values make the first task's writes
    # invisible in the second task's input, even with the complete payload.
    second_inputs = []
    for earlier_refresh in (0, 1):
        vm.release(a_id)
        vm.stage(a)
        vm.publish(a_id)
        vm.stage(make_settings(b_template, a_values, b_count))
        vm.run_refresh(a_id, earlier_refresh)
        assert (vm.executed & COLOR_STORES) == (COLOR_STORES if earlier_refresh else set())
        vm.stage(c)
        second_inputs.append(vm.run_refresh(a_id, 0, task=other))
    assert second_inputs == [Capture(a_id, 1, a, 0)] * 2
    print('[PASS] Earlier rewrite vs no rewrite with equal native colors: '
          'identical complete snapshot for the later task in both histories.')


if __name__ == '__main__':
    main()
