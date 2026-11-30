"""Replay a changed native list option with a stale setter notification.

The UI callback ordering and eligible EVF refresh are supplied. Selection,
queueing, transfer and the output curves come from the paired build.
"""
import sys
import struct
from pathlib import Path

from test_evf_selected_gamma import Scenario, component_modules
from test_photo_look_apply import APWithCP, ap


class CursorPeer(APWithCP, ap.SelectorHarness):
    pass


def run(directory, touch=False):
    s = Scenario(*component_modules(directory), ap_type=CursorPeer)
    h = s.ap
    stock = s.refresh(None, 2)
    assert h.call('a9clut_ui_open_selector') == 0
    h.paint()
    before = dict(h.internal_fs)
    h.setter_echo = 'clut_orig_c6_dispatch'
    outputs = []
    for slot in range(2):
        # The stub advances the option ID then reports the saved Off setter.
        count = len(h.registered_jobs)
        if touch:
            event=0x020f0001
            msg=h.scratch+0x8800
            h.mu.mem_write(msg,struct.pack('<7I',4,0,event,0,9,0xc6,slot+1))
            assert h.key(event,msg)==1
        else:
            h.key(0x02010003)
        assert h.word(12) == slot, ('wrong focused slot', slot, h.word(12))
        assert len(h.registered_jobs) == count + 1
        h.callback(h.registered_jobs[-1][1], 2)
        h.paint()
        outputs.append(s.refresh(slot, 2))
        s.check_mode2(s.records[slot])
    assert stock != outputs[0] != outputs[1] and stock != outputs[1]
    assert h.internal_fs == before
    print(('Touch row' if touch else 'Changed dial cursor') +
          ' plus stale Off notification: both distinct Gamma curves reach mode 2; no save.')


if __name__ == '__main__':
    run(Path(sys.argv[1]), '--touch' in sys.argv[2:])
