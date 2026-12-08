"""Confirm while the cursor's native job is still queued. No device I/O."""
import argparse
import struct
from pathlib import Path

from audit_cursor_gamma import CursorPeer
from test_evf_selected_gamma import component_modules
from test_photo_look_apply import ap, cp


def run(folder, off, after, old):
    c, a = component_modules(folder)
    raw = (ap.ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes()
    h = CursorPeer(*a, 0x10000000, {'acros.json': raw})
    h.peer = cp.CpUnicornHarness(*c, synthetic_gamma=True)
    h.peer.call(h.peer.syms['a9clut_cp_boot_init'])
    assert h.request(ap.REQ_SCAN) == h.request(ap.REQ_IMPORT, 0) == 0
    if off:
        assert h.request(ap.REQ_COMMIT, 0) == 0
    assert h.call('a9clut_ui_open_selector') == 0
    h.paint()
    baseline = dict(h.internal_fs)
    before = len(h.registered_jobs)
    if off:
        msg = h.scratch + 0x8800
        event = 0x020f0001
        h.mu.mem_write(msg, struct.pack('<7I', 4, 0, event, 0, 9, 0xc6, 0))
        h.key(event, msg)
    else:
        h.key(0x02010003)
    assert len(h.registered_jobs) == before + 1
    assert h.word(12) == (16 if off else 0)
    job = h.registered_jobs[-1][1]
    h.seconds += 14
    h.key(0x0201000c)
    assert len(h.registered_jobs) == before + 1
    h.seconds += after
    h.paint()  # UI may poll before the worker gets its turn
    h.callback(job, 2)
    h.paint()
    expired = old or after >= 15
    if expired:
        assert h.labels[-1] == 'Save unconfirmed. Reopen.', h.labels[-1]
    elif off:
        assert h.labels[-1] == 'Saved. MENU: back', h.labels[-1]
    else:
        assert h.labels[-1].startswith('Saved. CP OK: '), h.labels[-1]
    assert (baseline == h.internal_fs) == expired
    if not expired:
        assert h.word(16) == (16 if off else 0)
    print(('Off' if off else 'ACROS'), after, h.labels[-1])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--old', action='store_true')
    args = parser.parse_args()
    for off in (False, True):
        for after in ((1,) if args.old else (1, 15)):
            run(args.folder, off, after, args.old)
