"""Replay IDA-verified A9M3 4.00 photo snapshot and ColorMode instruction slices.

No full constructor or diagnostic implementation is executed. The harness
supplies the snapshot, the register state at each slice, the Image allocation
result and the model inputs to the AP encoder.
"""
import hashlib
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile

from unicorn import UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc
from unicorn import arm_const as arm
from unicorn import arm64_const as a64


# Original bytes at the indicated virtual addresses, read via IDA MCP.
CP = {
    0x4C32BA: '45f60c59',                  # MOVW R9, #0x5D0C
    0x4C32CA: 'd8f8000044f80900',          # task[R9] = [R8]
    0xBA55D6: '45f60c50205802f06ff90646',  # load task ID, call getter, save pointer
    0xBA78BE: (
        'd0b502af82b048f22034c0f27b14236883420cd041f63d01009041f65b00'
        '4ff4da72c0f22610c0f2261137f07bfd04f1080002b0d0bd'
    ),
    0xBA57AC: 'd0f8ec1ac6f80c1b',          # config ColorMode override into snapshot
    0x4BEBC6: 'd1f8ec2ac0f81821',          # copy selected ColorMode into task
    0x4BB8C6: 'caf80090',                  # Image[0] = task
    0x4C2CB8: '0446',                      # continuation saves Image::Create result
}
AP_ENCODER = 0x3317718
AP_TABLE = 0x450A470
AP_CODE = (
    '1f400071810000540000801240000039c0035fd63f2c0071e8030054808f00f0'
    '00c0119100486138610000102088208b00001fd660008052f5ffff1740008052f3'
    'ffff1720008052f1ffff1700028052efffff17e0018052edffff1760028052ebff'
    'ff1780028052e9ffff1720028052e7ffff1740028052e5ffff17a0008052e3ffff'
    '17a0018052e1ffff175f000039c0035fd6'
)
SNAPSHOT = 0x017B8320
REQUEST = 0x01AEE77C
TASK, IMAGE, SETTINGS = 0x2000000, 0x2010000, 0x2020000
DIAGNOSTIC = 0xBDF3E2
AP_STOP = 0x2030000


def verify_images():
    dev = (Path(__file__).resolve().parents[2] / 'unpacked/a9m3_fw/firmware.tar_unpacked'
           / '0700_part_image/dev')
    with (dev/'nflasha8_unpacked/cpapp-b.bin').open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()=='5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
        for va,hexdata in CP.items():
            data=bytes.fromhex(hexdata)
            f.seek(va-0x108000)
            assert f.read(len(data))==data, hex(va)
    with (dev/'nflasha15_unpacked/lib/appFw.so').open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()=='81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d'
        f.seek(0)
        elf=ELFFile(f)
        for va,hexdata in ((AP_ENCODER,AP_CODE),(AP_TABLE,'1600020406080e1012140a0c')):
            data=bytes.fromhex(hexdata)
            offset,=elf.address_offsets(va,len(data))
            f.seek(offset)
            assert f.read(len(data))==data, hex(va)


def map_code(vm, ranges):
    for page in sorted({addr & ~0xfff for addr in ranges}):
        vm.mem_map(page, 0x1000)
    for addr, code in ranges.items():
        assert addr % 0x1000 + len(bytes.fromhex(code)) <= 0x1000
        vm.mem_write(addr, bytes.fromhex(code))


def put(vm, addr, value):
    vm.mem_write(addr, struct.pack('<I', value))


def word(vm, addr):
    return struct.unpack('<I', vm.mem_read(addr, 4))[0]


def ap_color_mode(selection, base):
    vm = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    map_code(vm, {AP_ENCODER: AP_CODE, AP_TABLE: '1600020406080e1012140a0c'})
    vm.mem_map(AP_STOP, 0x2000)
    out = AP_STOP + 0x1000
    vm.mem_write(out, b'\xa5')
    for reg, value in ((a64.UC_ARM64_REG_X0, selection), (a64.UC_ARM64_REG_X1, base),
                       (a64.UC_ARM64_REG_X2, out), (a64.UC_ARM64_REG_LR, AP_STOP)):
        vm.reg_write(reg, value)
    vm.emu_start(AP_ENCODER, AP_STOP, count=50)
    assert vm.reg_read(a64.UC_ARM64_REG_PC) == AP_STOP
    return vm.mem_read(out, 1)[0]


def cp_at_handoff(request_id, snapshot_id, snapshot_mode, override=None):
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    # Return from the opaque diagnostic, so the mismatch continuation can
    # be measured. This does not claim the native diagnostic always returns.
    map_code(vm, {**CP, DIAGNOSTIC: '7047'})
    for addr, size in ((SNAPSHOT & ~0xfff, 0x2000), (REQUEST & ~0xfff, 0x1000),
                       (TASK, 0x10000), (IMAGE, 0x1000), (SETTINGS, 0x1000)):
        vm.mem_map(addr, size)
    vm.reg_write(arm.UC_ARM_REG_SP, TASK + 0x10000)
    calls = []
    vm.hook_add(UC_HOOK_CODE, lambda u, _a, _s, _d: calls.append(
        (u.reg_read(arm.UC_ARM_REG_R3), word(u, u.reg_read(arm.UC_ARM_REG_SP)))),
        begin=DIAGNOSTIC, end=DIAGNOSTIC)

    def run(start, end, *regs):
        for reg, value in regs:
            vm.reg_write(reg, value)
        vm.emu_start(start | 1, end, count=80)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == end

    put(vm, REQUEST, request_id)
    put(vm, SNAPSHOT, snapshot_id)
    put(vm, SNAPSHOT + 0x28 + 0xAEC, snapshot_mode)
    run(0x4C32BA, 0x4C32BE)
    run(0x4C32CA, 0x4C32D2, (arm.UC_ARM_REG_R8, REQUEST), (arm.UC_ARM_REG_R4, TASK))
    assert word(vm, TASK + 0x5D0C) == request_id
    run(0xBA55D6, 0xBA55E2)
    source = vm.reg_read(arm.UC_ARM_REG_R6)
    assert source == SNAPSHOT + 8
    if override is not None:
        put(vm, SETTINGS + 0xAEC, override)
        run(0xBA57AC, 0xBA57B4, (arm.UC_ARM_REG_R0, SETTINGS))
    run(0x4BEBC6, 0x4BEBCE, (arm.UC_ARM_REG_R0, TASK + 0x20),
        (arm.UC_ARM_REG_R1, source + 0x20))
    run(0x4BB8C6, 0x4BB8CA, (arm.UC_ARM_REG_R9, TASK), (arm.UC_ARM_REG_R10, IMAGE))
    run(0x4C2CB8, 0x4C2CBA, (arm.UC_ARM_REG_R0, IMAGE), (arm.UC_ARM_REG_R6, TASK))
    assert vm.reg_read(arm.UC_ARM_REG_R4) == IMAGE and word(vm, IMAGE) == TASK
    assert vm.reg_read(arm.UC_ARM_REG_R6) == TASK
    assert calls == ([] if request_id == snapshot_id else [(snapshot_id, request_id)])
    return source, word(vm, TASK + 0x138), word(vm, TASK + 0x5D0C) == word(vm, SNAPSHOT)


def main():
    verify_images()
    st = ap_color_mode(0, 0)
    fl3 = ap_color_mode(11, 11)
    custom_st = ap_color_mode(0xA, 0)
    assert (st, fl3, custom_st, ap_color_mode(0x10, 0)) == (0, 0x14, 0, 0xff)
    good = cp_at_handoff(7, 7, st)
    bad = cp_at_handoff(7, 8, st)
    assert good[:2] == bad[:2] == (SNAPSHOT + 8, 0)
    assert good[2] and not bad[2]
    assert cp_at_handoff(7, 7, fl3)[1] == 0x14
    assert cp_at_handoff(7, 7, custom_st)[1] == 0
    assert cp_at_handoff(7, 7, fl3, override=st)[1:] == (0, True)
    print('[PASS] Original getter, snapshot/override stores, Image handoff slices and AP ColorMode encoder')


if __name__ == '__main__':
    main()
