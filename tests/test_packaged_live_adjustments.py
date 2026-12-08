"""Replay ordinary AP color messages from packaged 4.00 code, offline.

The fixture follows test_packaged_live_source's native constructor setup.
Model getters, logging, synchronization and delivery are fixture boundaries;
the constructor, dispatcher, nine encoders and their wrappers execute.
"""
import argparse
from contextlib import contextmanager
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

from test_packaged_live_source import ap, component_modules
from test_photo_look_apply import APWithCP


STYLE = 0x402F
# User-facing order, per docs/photo-look-apply.md.
ADJUSTMENTS = (0x4030, 0x40F3, 0x40F4, 0x40F5, 0x4031, 0x4032, 0x40F6, 0x40F7)
CONSTRUCTOR, DISPATCH, TRANSPORT = 0x2FB9778, 0x32544E0, 0x33258D0
MODEL_ADJUSTMENTS = tuple(range(0x2865DC4, 0x2865EDD, 0x28))
IMAGING_QUEUE = 0x90030001
BUILD_ID_HEADER = struct.pack('<BBHI', 5, 11, 0x41F0, 0x41394C54)
REFRESH_ENVELOPE = struct.pack('<6I', 0, 1, 0, 0, 0, 0)
NATIVE_ONLY, OFF_SLOT = 2, 16
CANCELED, NOT_FOUND = -1410, -1411
NATIVE = (-2, 3, -4, 1, 5, 6, 2, 7)
OTHER_NATIVE = (8, -7, 6, 5, -4, 3, 4, 1)
ST_DEFAULTS = (0, 0, 0, 0, 0, 4, 3, 1)
PREVIEW_A = (1, -9, 7, 1, -4, 6, 4, 3)
PREVIEW_B = (-3, 4, -6, 9, 5, 3, 2, 1)
RET = bytes.fromhex('c0035fd6')


class OrdinaryLive:
    def __init__(self, host, elf, *, silent_peer=False):
        self.host, self.elf = host, elf
        self.bias, self.mu = host.bias, host.mu
        self.registers = [getattr(ap.A64, f'UC_ARM64_REG_X{i}') for i in range(31)]
        self.model = host.scratch + 0x24100
        self.job = host.scratch + 0x25000
        self.sequence = 0x80000020
        self.frames, self.locks = [], []
        self.silent_peer = silent_peer
        self.private_frames = []
        self.refreshes = host.refresh_requests
        self.redirects = {}
        self.pages = set()

        for address in (CONSTRUCTOR, DISPATCH, 0x32C996C, 0x3331000, 0x3332244, 0x3317718,
                        0x450A470, 0x420B3F0, 0x54CED78, 0x54CAFB8):
            self.page(address)
        for address, dest in ((0x54CED78, 0x545DD88), (0x54CAFB8, 0x420B3F0)):
            self.mu.mem_write(self.bias + address, struct.pack('<Q', self.bias + dest))
        host.stubs.pop(self.bias + 0x3332244, None)
        self.bind(0x2D50CBC, lambda: self.locks.append(self.reg(0)))
        self.bind(0x2D508C8, self.unlock)
        self.bind(0x3320378, lambda: self.result(self.sequence))
        for address, offset in ((0x28770FC, 0), (0x2853234, 4), (0x28575D4, 8),
                                (0x285285C, 12), (0x2857624, 16), (0x28607E0, 20),
                                (0x2865D4C, 0x40), (0x2865D60, 0x200)):
            self.bind(address, lambda off=offset: self.result(self.model + off))
        for i, address in enumerate(MODEL_ADJUSTMENTS):
            for getter in (address, address + 0x14):
                self.bind(getter, lambda i=i: self.result(self.model + 0x400 + 0x100*i))
        self.bind(0x2CAB4A0, lambda: self.result({0x10: 0, 0x11: 16, 0x12: 17}.get(
            self.reg(0), self.reg(0))))
        for address in (0x3459860, 0x3459920, 0x3458B08):
            self.bind(address, lambda: None)
        self.transport_stub = host.stubs.pop(self.bias + TRANSPORT)
        self.bind(TRANSPORT, self.transport)
        self.mu.hook_add(ap.uc.UC_HOOK_MEM_INVALID, self.missing)
        self.host.syms.update(ordinary_live_ctor=CONSTRUCTOR, ordinary_live_dispatch=DISPATCH)

    def reg(self, index):
        return self.mu.reg_read(self.registers[index])

    def result(self, value):
        self.mu.reg_write(self.registers[0], value)

    def word(self, address, value):
        self.mu.mem_write(address, struct.pack('<I', value & 0xffffffff))

    def reserve(self, address):
        if not any(lo <= address <= hi for lo, hi, _ in self.mu.mem_regions()):
            self.mu.mem_map(address & ~4095, 4096)

    def bind(self, address, callback):
        address += self.bias
        self.redirects[address] = callback
        self.reserve(address)
        self.mu.mem_write(address, RET)
        self.mu.hook_add(ap.uc.UC_HOOK_CODE, lambda *_: callback(), begin=address, end=address)

    def page(self, address):
        page = address & ~4095
        target = self.bias + page
        off, = self.elf.address_offsets(page, 4096)
        self.elf.stream.seek(off)
        self.reserve(target)
        self.mu.mem_write(target, self.elf.stream.read(4096))
        for p in self.redirects.keys() | self.host.stubs.keys():
            if target <= p < target + 4096 and p != self.bias + 0x3332244:
                self.mu.mem_write(p, RET)
        self.pages.add(page)

    def missing(self, mu, kind, address, size, value, data):
        va = address - self.bias
        page = va & ~4095
        if page in self.pages:
            return False
        # As in the source fixture, native lookup-table data comes from the
        # packaged ELF. Instruction fetch outside the setup is an error.
        if kind == ap.uc.UC_MEM_READ_UNMAPPED and 0 <= va < 0x5600000:
            self.page(va)
            return True
        return False

    def unlock(self):
        assert self.locks.pop() == self.reg(0)

    def transport(self):
        queue, address, size, api = (self.reg(i) for i in range(4))
        if (queue, size, api) == (IMAGING_QUEUE, 12, 0):
            raw = bytes(self.mu.mem_read(address, 12))
            cmd, = struct.unpack_from('<H', raw, 2)
            assert cmd in (STYLE, *ADJUSTMENTS), f'unexpected native command {cmd:#x}'
            self.frames.append(raw)
            self.result(0)
            return
        if self.silent_peer:
            # Delivery succeeds, but the peer discards the request. There is
            # no reply to inject; the actual worker must time out on its own.
            self.private_frames.append((queue, api, bytes(self.mu.mem_read(address, size))))
            self.result(0)
            return
        assert isinstance(self.host, APWithCP), ('unexpected private RPC', queue, size, api)
        # The host's pre-existing hook is inert while its stub is removed.
        # Call that same handler exactly once for private AP/CP traffic.
        pc = self.bias + TRANSPORT
        self.host.stubs[pc] = self.transport_stub
        try:
            self.host._on_code(self.mu, pc, 4, None)
        finally:
            del self.host.stubs[pc]

    def inputs(self, *, gate=0, slot=0, base=0, adjustments=None):
        for offset, value in ((0, gate), (4, slot), (8, 1), (12, 1)):
            self.word(self.model + offset, value)
        self.word(self.model + 0x40 + 4*({0x12: 17}.get(slot, slot)), base)
        self.word(self.model + 0x210, base)
        if adjustments is not None:
            for i, value in enumerate(adjustments):
                for j in range(0, 0x100, 4):
                    self.word(self.model + 0x400 + 0x100*i + j, value)

    def construct(self, job=None):
        self.host.call('ordinary_live_ctor', self.job if job is None else job)
        assert not self.locks

    def dispatch(self, job=None):
        start = len(self.frames)
        job = self.job if job is None else job
        snapshot = bytes(self.mu.mem_read(job + 0x14, 0x20))
        self.host.call('ordinary_live_dispatch', job)
        assert bytes(self.mu.mem_read(job + 0x14, 0x20)) == snapshot
        return self.frames[start:]

    def send_style(self, *, gate=0, slot=0, base=0, adjustments=ST_DEFAULTS):
        """Return the exact 0x402F bytes emitted by one native dispatch."""
        assert len(adjustments) == 8
        self.inputs(gate=gate, slot=slot, base=base, adjustments=adjustments)
        self.construct()
        frames = self.dispatch()
        assert len(frames) == 9
        style = frames[0]
        assert struct.unpack_from('<HI', style, 2) == (STYLE, self.sequence)
        self.sequence = (self.sequence + 1) & 0xffffffff
        return style


@contextmanager
def attach_live(host, folder, *, silent_peer=False):
    """Attach once to an existing, matching packaged AP host (e.g. APWithCP)."""
    with (folder / 'lib/appFw.so').open('rb') as f:
        yield OrdinaryLive(host, ELFFile(f), silent_peer=silent_peer)


@contextmanager
def packaged_live(folder, files=None):
    _, module = component_modules(folder)
    host = ap.ApUnicornHarness(*module, 0x10000000, files or {})
    with attach_live(host, folder, silent_peer=True) as live:
        yield live


def expect_frames(frames, seq, style, values):
    assert len(frames) == 9, [frame.hex() for frame in frames]
    for frame, cmd, value in zip(frames, (STYLE, *ADJUSTMENTS), (style, *values)):
        expected = struct.pack('<BBHIB3x', 5, 0, cmd, seq, value & 0xff)
        # The last three style bytes belong to the separate provenance audit.
        n = 9 if cmd == STYLE else 12
        assert frame[:n] == expected[:n], (f'command {cmd:#06x}', frame.hex(), expected.hex())


def check_factory(live):
    for values in (NATIVE, OTHER_NATIVE):
        live.inputs(adjustments=values)
        live.construct()
        # A later model write must not change the already-constructed request.
        live.inputs(adjustments=OTHER_NATIVE if values == NATIVE else NATIVE)
        expect_frames(live.dispatch(), live.sequence, 0, values)
        live.sequence += 1


def expect_build_id_probes(live, count):
    # Count every private send: an upload, other RPC or retry must fail this
    # check, even if it produces the same nine native frames.
    frames = live.private_frames
    assert len(frames) == count, (f'expected {count} BUILD_ID probes',
                                  [frame.hex() for _, _, frame in frames])
    for queue, api, frame in frames:
        assert (queue, api) == (IMAGING_QUEUE, 0)
        assert len(frame) == 32 and frame[:8] == BUILD_ID_HEADER and frame[12:] == bytes(20), frame.hex()


def check_queue(live):
    host = live.host
    assert host.request(ap.REQ_SCAN) == 0
    for slot in (0, 1):
        assert host.request(ap.REQ_IMPORT, slot, slot) == 0
    assert live.refreshes == []

    def submit(slot, desired=None, *, kind=ap.REQ_PREVIEW):
        settings = 0
        if desired is not None:
            settings = host.scratch + 0x27000
            edits = [new - old for new, old in zip(desired, ST_DEFAULTS)]
            live.mu.mem_write(settings, struct.pack('<8hHH', *edits, 100, 0))
        return host.call('a9clut_worker_submit', kind, slot, 0, 0, settings)

    def replay(values, *, gate=0, slot=0):
        live.inputs(gate=gate, slot=slot, adjustments=NATIVE)
        live.construct()
        expect_frames(live.dispatch(), live.sequence, 0, values)
        live.sequence += 1

    # Queue A, then B before the owner executes. Submitting B overwrites the
    # fixture's settings buffer, so only the worker's by-value B can survive.
    registration_count, frame_count = len(host.registered_jobs), len(live.frames)
    first = submit(0, PREVIEW_A)
    assert first and host.poll(first) == 'waiting'
    second = submit(1, PREVIEW_B)
    assert second and first != second
    assert (host.poll(first), host.poll(second)) == (CANCELED, 'waiting')
    assert len(host.registered_jobs) == registration_count + 1
    assert live.refreshes == [] and len(live.frames) == frame_count
    expect_build_id_probes(live, 0)
    live.mu.mem_write(host.scratch + 0x27000, bytes(20))
    host.callback(host.registered_jobs[-1][1], 2)
    assert (host.poll(first), host.poll(second)) == (CANCELED, NATIVE_ONLY)
    assert live.refreshes == [REFRESH_ENVELOPE] and len(live.frames) == frame_count
    expect_build_id_probes(live, 1)
    replay(PREVIEW_B)
    replay(NATIVE, gate=1)  # alternate model branch, same encoded ST
    replay(NATIVE, slot=10)  # ordinary native custom slot with ST base

    # A subsequent eligible request really changes all eight wire scalars.
    ticket = submit(0, PREVIEW_A)
    assert ticket and host.poll(ticket) == 'waiting'
    host.callback(host.registered_jobs[-1][1], 2)
    assert host.poll(ticket) == NATIVE_ONLY and live.refreshes == [REFRESH_ENVELOPE]*2
    replay(PREVIEW_A)

    # An empty slot must neither replace proven values nor request a refresh.
    ticket = submit(15, PREVIEW_B)
    assert ticket and host.poll(ticket) == 'waiting'
    host.callback(host.registered_jobs[-1][1], 2)
    assert host.poll(ticket) == NOT_FOUND and live.refreshes == [REFRESH_ENVELOPE]*2
    replay(PREVIEW_A)

    ticket = submit(OFF_SLOT)
    assert ticket and host.poll(ticket) == 'waiting'
    host.callback(host.registered_jobs[-1][1], 2)
    assert host.poll(ticket) == NATIVE_ONLY and live.refreshes == [REFRESH_ENVELOPE]*3
    replay(NATIVE)
    expect_build_id_probes(live, 1)

    # A successful local save still cannot upload after the failed probe.
    ticket = submit(0, PREVIEW_A, kind=ap.REQ_COMMIT)
    assert ticket and host.poll(ticket) == 'waiting'
    host.callback(host.registered_jobs[-1][1], 2)
    assert host.poll(ticket) == NATIVE_ONLY and live.refreshes == [REFRESH_ENVELOPE]*4
    replay(PREVIEW_A)
    expect_build_id_probes(live, 1)

    host.call('a9clut_hook_power_quiesce')
    host.call('a9clut_hook_power_resume')
    expect_build_id_probes(live, 1)
    for values in (PREVIEW_A, PREVIEW_B):
        ticket = submit(0, values)
        assert ticket and host.poll(ticket) == 'waiting'
        host.callback(host.registered_jobs[-1][1], 2)
        assert host.poll(ticket) == NATIVE_ONLY
        expect_build_id_probes(live, 2)
        replay(values)
    assert live.refreshes == [REFRESH_ENVELOPE]*6
    expect_build_id_probes(live, 2)


def check(folder, factory_only=False):
    files = {} if factory_only else {
        name + '.json': (ap.ROOT / 'build/a7m4-public-looks' / f'filters_fuji_{name}.json').read_bytes()
        for name in ('acros', 'velvia')
    }
    with packaged_live(folder, files) as live:
        check_factory(live)
        print('PASS: all nine native AP records match both constructor snapshots.')
        if not factory_only:
            check_queue(live)
            print('PASS: packaged preview selects B over queued A, then A, then Off; '
                  'silent CP permits one BUILD_ID per session and no uploads.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--factory-only', action='store_true',
                        help='check the nine original encoders on a pre-preview component')
    args = parser.parse_args()
    check(args.folder, args.factory_only)
