"""Exit after a preview and before the native queue runs the confirmation.

The fixture controls time and native callbacks. It neither captures a photo
nor operates the gallery. Verify CP, AP capture eligibility and durable index
separately, including a previously saved look rather than just saved Off.
"""
import argparse
from pathlib import Path
from audit_cursor_gamma import CursorPeer
from test_evf_selected_gamma import Scenario, component_modules, ap, cp


def run(pair, saved, trigger, old=False):
    scenario = Scenario(*pair, ap_type=CursorPeer)
    h, peer = scenario.ap, scenario.cp
    if saved is not None:
        assert h.request(ap.REQ_COMMIT, saved) == 0
    durable = dict(h.internal_fs)
    assert h.call('a9clut_ui_open_selector') == 0
    h.paint()
    h.key(0x02010003 if saved is None else 0x02010000)  # Off -> ACROS or Velvia -> ACROS
    assert h.word(12) == 0
    h.callback(h.registered_jobs[-1][1], 2)
    h.key(0x0201000c)
    job = h.registered_jobs[-1][1]
    ticket = int.from_bytes(h.mu.mem_read(job+84,4),'little')
    count = len(h.registered_jobs)
    h.key(0x0201000f)
    assert h.word(0) == 0 and h.forwarded[-1] == 0x0201000f
    def identities():
        ca, aa = peer.SCRATCH+0x4000, h.scratch+0x4800
        c = peer.call(peer.syms['a9clut_cp_read_selection'], ca)
        a = h.call('a9clut_ap_frame_selection', aa, aa+0x100)
        # CP selection embeds its source; AP returns the library separately.
        return (int.from_bytes(peer.mu.mem_read(ca+48,4),'little') if c else None,
                int.from_bytes(h.mu.mem_read(aa+0x100,4),'little') if a else None)
    assert identities() == (0, 0)
    h.rpc_log.clear()
    h.seconds += 15
    if trigger == 'execute': h.callback(job, 2)
    elif trigger == 'poll': assert h.poll(ticket) < 0
    elif trigger == 'metadata': assert not h.call('a9clut_worker_submit', 10)
    elif trigger == 'new_choice':
        assert h.request(ap.REQ_PREVIEW, 1) == 0
        assert h.poll(ticket) < 0 and h.internal_fs == durable
        assert identities() == (1, 1) and len(h.registered_jobs) == count+1
        return
    elif trigger == 'new_session':
        h.call('a9clut_hook_power_quiesce')
        h.callback(job, 2)
        assert h.poll(ticket) < 0 and not h.rpc_log and h.internal_fs == durable
        assert len(h.registered_jobs) == count
        return
    else: raise ValueError(trigger)
    rc = h.poll(ticket)
    assert rc < 0 and not h.rpc_log and h.internal_fs == durable
    if old:
        assert len(h.registered_jobs) == count and identities() == (0, 0)
    else:
        assert len(h.registered_jobs) == count+1
        restore = h.registered_jobs[-1][1]
        assert restore != job
        h.callback(job, 2)  # late or repeated invocation, before restore
        h.callback(job, 1)
        assert not h.rpc_log and len(h.registered_jobs) == count+1
        h.callback(restore, 2)
        assert identities() == (saved, saved)
        assert h.rpc_log == ([cp.OP_OFF] if saved is None else [cp.OP_SELECT])
        assert h.poll(ticket) == rc and h.internal_fs == durable
    print(trigger, 'saved', saved, 'after exit:', identities(), 'extra jobs:', len(h.registered_jobs)-count)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('components', type=Path)
    parser.add_argument('--old', action='store_true')
    args = parser.parse_args()
    pair = component_modules(args.components)
    for saved in (None, 1):
        for trigger in (('execute','poll') if args.old else ('execute','poll','metadata','new_choice','new_session')):
            run(pair, saved, trigger, args.old)
