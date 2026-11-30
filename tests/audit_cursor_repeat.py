"""C6 repeat requests redelivery; only the later ordinary key steps the model."""
import struct
import sys
from pathlib import Path
from audit_cursor_gamma import CursorPeer
from test_evf_selected_gamma import Scenario, component_modules
from test_photo_look_apply import ap


class RepeatPeer(CursorPeer):
    def _on_code(self, mu, addr, size, data):
        if self.stubs[addr] == 'clut_orig_c6_dispatch':
            event = mu.reg_read(ap.A64.UC_ARM64_REG_X2)
            if event in (0x02010000, 0x02050001):
                row, = struct.unpack('<I', mu.mem_read(self.native_opt, 4))
                mu.mem_write(self.native_opt, struct.pack('<I', row-1))
        super()._on_code(mu, addr, size, data)


def run(directory):
    s = Scenario(*component_modules(directory), ap_type=RepeatPeer)
    h = s.ap
    assert h.call('a9clut_ui_open_selector') == 0
    h.paint()
    files = dict(h.internal_fs)
    def step(key, slot):
        jobs = len(h.registered_jobs)
        assert h.key(key) == 1 and h.word(12) == slot
        assert len(h.registered_jobs) == jobs+1
        h.callback(h.registered_jobs[-1][1], 2)
        h.paint()
        s.refresh(slot, 2)
        s.check_mode2(s.records[slot])
    down, up = 0x02010003, 0x02010000
    s.refresh(None, 2)
    step(down, 0)
    step(down, 1)
    def repeat(key, original, dest):
        observed = (h.word(12), h.word(104), len(h.registered_jobs), list(h.rpc_log))
        forwarded = len(h.forwarded)
        h.key(key)
        assert h.forwarded[forwarded:] == [key]
        assert (h.word(12), h.word(104), len(h.registered_jobs), h.rpc_log) == observed, hex(key)
        # Native event manager delivers the new event later (or might not).
        step(original, dest)
    repeat(0x02010002, up, 0)
    repeat(0x02010005, down, 1)
    step(0x02050001, 0)  # actual main wheel, no repeat registration
    assert files == h.internal_fs
    print('Repeat notifications issued zero previews; redelivered keys and direct wheel each '
          'selected the expected mode-2 Gamma once.')


if __name__ == '__main__':
    run(Path(sys.argv[1]))
