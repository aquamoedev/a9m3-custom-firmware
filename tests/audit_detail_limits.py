"""Replay held keys at both bounds of real ACROS controls on the packaged AP."""
from pathlib import Path
import sys
from audit_cursor_gamma import CursorPeer
from test_evf_selected_gamma import Scenario, component_modules


def run(directory):
    s = Scenario(*component_modules(directory), ap_type=CursorPeer)
    h = s.ap
    assert h.call('a9clut_ui_open_selector') == 0
    h.paint()
    h.key(0x02010003)
    h.callback(h.registered_jobs[-1][1], 2)
    assert h.word(12) == 0 and h.call('a9clut_ui_enter_detail') == 0
    saved = dict(h.internal_fs)
    def detail(key):
        assert h.call('a9clut_hook_c7_dispatch', 0, 0, key) == 1
    up, down = 0x02010002, 0x02010005
    for field, offset in ((0, 20), (8, 36)):
        if field == 8:
            detail(0x02010006)  # left from Contrast wraps to Strength
        assert h.word(76) == field
        for key in (up, down, up):
            for _ in range(35):
                before = bytes(h.mu.mem_read(h.ui + offset, 2))
                count = len(h.registered_jobs)
                detail(key)
                changed = before != bytes(h.mu.mem_read(h.ui + offset, 2))
                issued = len(h.registered_jobs) - count
                assert issued == int(changed), (field, hex(key), before.hex(), changed, issued)
                if not changed:
                    break
                h.callback(h.registered_jobs[-1][1], 2)
            else:
                raise AssertionError('control never reached its limit')
    assert h.internal_fs == saved
    print('Contrast and strength: both limits suppressed extra jobs; each effective step queued once.')


if __name__ == '__main__':
    run(Path(sys.argv[1]))
