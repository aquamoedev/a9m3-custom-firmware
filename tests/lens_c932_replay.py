"""Offline C932 scenarios. Only service boundaries are mocked, never predicates.

AP cache identity is an observation; CP capabilities and wait states are hypotheses.
No device transport, builder changes, firmware output or physical timing claims.
"""
import json
from pathlib import Path
import struct

from unicorn import arm_const as a
from lens_unlock_replay import CP, LENS, OUT, STATE, STACK, builder
from test_lens_archived_cadence import (ARCHIVES, PARAM_RAM, PARAM_SHA,
                                       bind_second, read_parameter)
from test_lens_wait_chain import fixture, NOW, LENS_WAIT, EXCLUSION

IDENT = 0xC932
SUPPORT = 0x17B0B28


def diagnostic_bypass(stock):
    """In-memory diagnostic only; not a builder profile or emitted firmware."""
    off = 0x450A3E - builder.CP_LOAD_BASE
    assert stock[off:off+2] == bytes.fromhex('10b1')
    patched = bytearray(stock)
    patched[off:off+2] = bytes.fromhex('02e0')  # b 0x450a46
    return bytes(patched)


def command_inventory(image, ident, selector=0):
    vm = CP(image)
    vm.lens(ident)
    # Full synthetic vector for commands 1..255; restores non-vector fields
    # naturally, since bytes LENS+1..32 precede the ID and status.
    vm.u.mem_write(LENS+1, b'\xff'*32)
    vm.byte(0x14BA660, 1)
    vm.byte(0x1BD0D95, selector)
    result = [cmd for cmd in range(1, 256) if vm.run(0x4509E8, cmd)]
    return result


def support_setup(vm, ident, advertise4a):
    vm.lens(ident)
    vm.u.mem_write(LENS+1, b'\xff'*16)
    if not advertise4a:
        vm.byte(LENS+10, 0xFD)
    vm.byte(0x14BA660, 1)
    vm.byte(0x1BD0D95, 0)
    vm.run(0xB271FE, count=30000)
    assert 0x4509E8 in vm.trace and 0xB2FE16 in vm.trace
    return vm.read(SUPPORT+0x4A, 1)[0]


def wait_chain(image, ident, advertise4a):
    vm, events = fixture(image, NOW)
    supported = support_setup(vm, ident, advertise4a)
    services = dict(vm.boundaries)
    request = 0x1AA05F8+40
    vm.u.mem_write(0x1AA05F8, bytes(0x80))
    vm.byte(request+4, 1); vm.word(request+8, 123); vm.byte(request+12, 1)
    callback = 0xB2FC71
    vm.word(request+0x28, callback)
    vm.word(LENS_WAIT, 0x13B7598)
    vm.word(LENS_WAIT+16, 1); vm.word(LENS_WAIT+60, 200000)
    vm.byte(0x1393B20+0x2772, 0)
    sent, alarms, callbacks = [], [], []
    def send(peer):
        sent.append(peer.read(peer.u.reg_read(a.UC_ARM_REG_R0), 24).hex())
        peer.ret(0)
    def alarm(peer):
        alarms.append([peer.u.reg_read(a.UC_ARM_REG_R0), peer.u.reg_read(a.UC_ARM_REG_R1)])
        peer.ret(0)
    def accepted(peer):
        callbacks.append(peer.u.reg_read(a.UC_ARM_REG_R0)); peer.ret(0)
    vm.boundaries.update({0x451E58: send, 0x45242C: send,
                          0xBDF3E2: lambda p: p.ret(0), 0x63C76C: lambda p: p.ret(0),
                          0x63C278: alarm, callback & ~1: accepted})
    vm.run(0xB19B74, 0x13B7598, LENS_WAIT)
    assert len(sent) == 1 and 0xAF70E4 in vm.trace
    state = struct.unpack('<I', vm.read(LENS_WAIT, 4))[0]
    assert state == 0x13B759C
    move_trace = set(vm.trace)
    # Select the same non-override policy for every hypothesis; not an AF enum.
    vm.byte(0x14AE248, 1); vm.byte(0x1AA41C4, 0)
    vm.word(0x1AA51D8, 1)
    vm.boundaries = services
    vm.boundaries.update({0x644D0C: lambda p: p.ret(0), 0x645164: lambda p: p.ret(0)})
    deadlines = list(struct.unpack('<II', vm.read(LENS_WAIT+24, 8)))
    events.clear()
    vm.run(0xBB6B12, EXCLUSION, 1)
    native = (0xB193CE, 0xB18C32, 0xB1A44E, 0xB1A238, 0xB2F860, 0xB27A20)
    delay = struct.unpack('<I', vm.read(EXCLUSION+24, 4))[0]
    return {'id': ident, 'declared_4a': advertise4a, 'supported_4a': supported,
            'opcode': int(sent[0][:2], 16), 'focuswait_object': hex(state),
            'deadlines_after_move': deadlines, 'exclusion_q8': delay,
            'timer_arm': [args for name, args in events if name == 'timer_arm'],
            'alarms': alarms, 'accepted_callbacks': callbacks,
            'move_trace': [hex(v) for v in (0xB19B74, 0xAF70E4) if v in move_trace],
            'wait_trace': [hex(v) for v in native if v in vm.trace]}


def primary_from_archive(vm, selector, rate=0):
    """Like joined_primary_cadence but deliberately does NOT synthesize tables."""
    vm.u.mem_write(STATE, bytes(0x7000))
    vm.byte(STATE+0xA41, 1); vm.word(STATE+0x44, 1); vm.word(STATE+0x34, selector)
    for field in (0x38, 0x39, 0x3A, 0x3B): vm.byte(STATE+field, rate)
    vm.word(STACK+0x24, STATE); vm.word(STACK+0x1C, 4)  # ShutterType, not AF
    for reg, value in ((a.UC_ARM_REG_R9, STATE), (a.UC_ARM_REG_R5, STATE+0xA41),
                       (a.UC_ARM_REG_R6, 0), (a.UC_ARM_REG_R4, rate),
                       (a.UC_ARM_REG_R10, 0), (a.UC_ARM_REG_R11, 0)):
        vm.u.reg_write(reg, value)
    vm.byte(0x1B030B7, 0)
    vm.boundaries = {0xBDF3E2: lambda p: p.ret(0)}
    return vm.run(0x4FA6B4, end=0x4FA6F0)


def sequencer_mode(vm, interval):
    vm.word(STATE+0xBEC, 4); vm.word(STATE+0x9F4, interval)
    vm.word(0x1AA5184, 0); vm.byte(0x1B03048+0xC1, 0)
    vm.u.reg_write(a.UC_ARM_REG_R9, STATE); vm.u.reg_write(a.UC_ARM_REG_R11, 0x1B03048)
    queued = []
    def queue(peer):
        queued.append([list(struct.unpack('<5I', peer.read(peer.u.reg_read(a.UC_ARM_REG_R1), 20))),
                       peer.u.reg_read(a.UC_ARM_REG_R2)])
        peer.ret(0)
    vm.boundaries = {0x566464: queue, 0xB0B262: lambda p: p.ret(0)}
    vm.run(0x4FAA14, end=0x4FAA5E)
    assert len(queued) == 1 and queued[0][0] == [0x8D619F, 0, 0xB1A3B1, 0, 0]
    return queued[0][1]


def replay(stock):
    builder.verify_stock(stock)
    cadence = builder.apply_patches(stock, builder.PROFILE, acknowledge_experimental=True)
    bypass = diagnostic_bypass(stock)
    images = {'stock': stock, 'cadence_only': cadence, 'mask_bypass_diagnostic': bypass}
    result = {'schema': 1, 'id': IDENT, 'stock_cp_sha256': builder.sha256(stock),
              'authority': 'offline stock-instruction replay with synthetic CP state',
              'hardware_ready': False, 'selector': 0,
              'limitations': ['AP cache is non-atomic and freshness is unknown',
                              'No observed CP capability vector or effective burst speed',
                              'Category 4 and sequencer mode are not physical AF-C',
                              'Injected clock/OS/timer/send services are not a physical lens ACK',
                              'BK4 archive defaults are not current camera NVRAM',
                              'Mask bypass is in-memory only, not a builder profile'],
              'cadence_delta': builder.describe_delta(stock, cadence)}
    result['classifier'] = {}
    result['commands'] = {}
    for name, image in images.items():
        vm = CP(image); vm.lens(IDENT)
        result['classifier'][name] = {'flag': vm.read(0x1BD1328, 1)[0],
                                     'predicate': vm.run(0xB2FC7C)}
        result['commands'][name] = command_inventory(image, IDENT)
    ordinary = command_inventory(stock, 0x1F73)
    result['commands']['sony_1f73'] = ordinary
    result['stripped_commands'] = sorted(set(ordinary) - set(result['commands']['stock']))
    vm = CP(stock)
    result['mask_hex'] = {'flagged': vm.read(0x450A70, 32).hex(),
                          'non_flagged_selector0': vm.read(0x1233F18, 32).hex()}
    result['hypotheses'] = {}
    for advertised in (True, False):
        key = 'A_declares_4a' if advertised else 'B_lacks_4a'
        result['hypotheses'][key] = {name: wait_chain(image, IDENT, advertised)
                                     for name, image in images.items()}
    result['sony_1f73_no_4a'] = wait_chain(stock, 0x1F73, False)
    # Native second-region BK4 reader, pinned complete archive and parameter.
    blob = (ARCHIVES/'CX89601_CN2.bin').read_bytes()
    evidence = json.loads(Path(__file__).with_name('lens_archived_cadence_evidence.json').read_text())
    expected = next(row for row in evidence['regions'] if row['file'] == 'CX89601_CN2.bin')
    assert builder.sha256(blob) == expected['sha256']
    result['archive'] = {'file': expected['file'], 'sha256': expected['sha256'],
                         'parameter_id': '0x300af', 'parameter_sha256': PARAM_SHA}
    result['cadence'] = {}
    for name, image in images.items():
        vm = CP(image); vm.lens(IDENT); bind_second(vm, blob)
        assert read_parameter(vm, 0x300AF, PARAM_RAM, 256) == 256
        assert builder.sha256(vm.read(PARAM_RAM, 256)) == PARAM_SHA
        rows = []
        for label, selector in (('Hi+', 3), ('Hi', 0), ('Mid', 1), ('Lo', 2)):
            interval = primary_from_archive(vm, selector)
            assert all(pc in vm.trace for pc in (0xB2FC7C, 0xBD18A2, 0x554D54))
            rows.append({'mode': label, 'selector': selector, 'interval_ms': interval,
                         'queued_sequencer_mode': sequencer_mode(vm, interval)})
        result['cadence'][name] = rows
    result['filters'] = {}
    for name, image in images.items():
        vm = CP(image); vm.lens(IDENT)
        filters = {}
        for address in (0xB2FE22, 0xB2FE6E):
            vm.u.mem_write(OUT, b'\xff'*64); vm.run(address, OUT)
            filters[hex(address)] = vm.read(OUT, 64).hex()
        result['filters'][name] = filters
    return result


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--summary', type=Path, required=True)
    args = parser.parse_args()
    summary = replay(builder.STOCK_CPAPP.read_bytes())
    # Exclusive publication: never overwrite unrelated tmp artifacts.
    with args.summary.open('x', encoding='utf-8', newline='\n') as out:
        json.dump(summary, out, indent=2); out.write('\n')
    print(json.dumps(summary, indent=2))
