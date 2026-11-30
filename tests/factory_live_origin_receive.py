"""Exercise the packaged CP live-origin guard via the stock command table.

LiveOriginReceiver(peer, image) can share the CP VM used by the EVF audit.
It starts at the native outer indirect dispatch, after the unrelated sender
callback. It also runs the real inner batch dispatcher for the negative case.
Neither path substitutes the shared 0x402F leaf or writes eligibility state.
"""
import struct

from unicorn import arm_const as arm


BASE = 0x108000
OUTER, RETURN = 0x38E3B0, 0x38E3B8
BATCH_DISPATCH = 0x38E210
TABLE, ENTRY = 0x13A94B4, 0x13A9824
SETTINGS_STYLE, TRACE_FLAGS = 0x16B86B4, 0x1B0307A
BATCH_SENDER = 0x190A844
AP_SRC = 0x80020002
GATES = (
    (0x38749C, "a9clut_gate_live_style"),
    (0x384B58, "a9clut_gate_live_init"),
    (0x384F7C, "a9clut_gate_live_restore"),
    (0x95C99A, "a9clut_gate_live_defaults"),
)


def native_style(seq, raw=0, *, tag=bytes(3)):
    return struct.pack("<BBHIB", 5, 0, 0x402F, seq, raw) + tag


def _branch_target(image, site):
    a, b = struct.unpack_from("<HH", image, site - BASE)
    assert a & 0xf800 == 0xf000 and b & 0xd000 == 0x9000, hex(site)
    s = (a >> 10) & 1
    j1, j2 = (b >> 13) & 1, (b >> 11) & 1
    imm = ((s << 24) | ((1 ^ j1 ^ s) << 23) | ((1 ^ j2 ^ s) << 22)
           | ((a & 0x3ff) << 12) | ((b & 0x7ff) << 1))
    return site + 4 + imm - (0x2000000 if s else 0)


class LiveOriginReceiver:
    def __init__(self, peer, image):
        self.peer, self.mu = peer, peer.mu
        self.addr = peer.SCRATCH + 0x12000
        for site, symbol in GATES:
            assert _branch_target(image, site) == (peer.syms[symbol] & ~1), symbol
        self.query = peer.syms["a9clut_cp_live_direct_st"]
        for lo, hi in ((OUTER, RETURN), (BATCH_DISPATCH, 0x38E2AC),
                       (0x38749C, 0x3874CC), (TABLE, TABLE + 0x166 * 20)):
            for page in range(lo & ~4095, hi, 4096):
                self._map(page)
            self.mu.mem_write(lo, bytes(image[lo - BASE:hi - BASE]))
        assert struct.unpack("<HI", bytes(self.mu.mem_read(ENTRY, 2)) +
                             bytes(self.mu.mem_read(ENTRY + 4, 4))) == (0x402F, 0x38749D)
        self._map(SETTINGS_STYLE & ~4095)
        self._map(TRACE_FLAGS & ~4095)
        self._map(BATCH_SENDER & ~4095)
        self.mu.mem_write(TRACE_FLAGS, b"\0")  # Disable the unrelated stock trace.

    def _map(self, page):
        if not any(lo <= page <= hi for lo, hi, _ in self.mu.mem_regions()):
            self.mu.mem_map(page, 4096)

    def direct(self):
        return bool(self.peer.call(self.query))

    def receive(self, packet, *, source=AP_SRC, size=12, batch=False):
        """Run one native style write, returning post-write EVF eligibility."""
        assert len(packet) == 12 and packet[2:4] == b"\x2f\x40"
        mu, p = self.mu, self.addr
        mu.mem_write(p - 12, struct.pack("<II", source, size))
        mu.mem_write(p, packet)
        if batch:
            # The real 0x4063 handler passes this pointer and command to here.
            # Select the inner dispatcher's path without the sender callback.
            mu.mem_write(BATCH_SENDER, struct.pack("<I", source ^ 1))
            self.peer.call(BATCH_DISPATCH, 0x402F, p)
        else:
            sp = self.peer.STACK_TOP - 0x400
            for reg, value in ((arm.UC_ARM_REG_SP, sp), (arm.UC_ARM_REG_R4, p),
                               (arm.UC_ARM_REG_R5, ENTRY + 8)):
                mu.reg_write(reg, value)
            mu.emu_start(OUTER | 1, RETURN, count=4000)
            assert mu.reg_read(arm.UC_ARM_REG_PC) == RETURN
            assert mu.reg_read(arm.UC_ARM_REG_SP) == sp
            assert mu.reg_read(arm.UC_ARM_REG_R0) == 1
        assert bytes(mu.mem_read(p, 12)) == packet
        assert struct.unpack("<I", mu.mem_read(SETTINGS_STYLE, 4))[0] == packet[8]
        return self.direct()


def check_live_origin(peer, image, selected_record, *, turn_off=None):
    """Use the selected AP record that corresponds to this peer's active recipe."""
    tag = bytes(selected_record[9:12])
    assert len(tag)==3 and (tag[0]==0x53 or tag[0]&0x80)
    rx = LiveOriginReceiver(peer, image)
    assert not rx.direct()
    assert not rx.receive(native_style(1))  # Plain ST, zero original padding.
    seq = 2
    for veto, kwargs in (
        (native_style(2), {}),   # Same seq, untagged direct/custom-ST alias.
        (native_style(5, 0x14), {}),  # FL3.
        (native_style(7, 0x14, tag=tag), {}),  # Tag cannot override raw style.
        (native_style(9, tag=tag), {"source": 0x80020003}),
        (native_style(11, tag=tag), {"size": 11}),
        (native_style(13, tag=tag), {"batch": True}),
    ):
        assert rx.receive(native_style(seq, tag=tag))
        assert not rx.receive(veto, **kwargs)
        seq += 2
    if turn_off is not None:
        assert rx.receive(native_style(14, tag=tag))
        turn_off()
        assert not rx.direct()
    assert not rx.receive(native_style(15))
    return rx
