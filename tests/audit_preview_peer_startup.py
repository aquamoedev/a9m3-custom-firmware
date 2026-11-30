"""Replay an initial BUILD_ID failure, then move to a different look."""
import sys
from pathlib import Path

from test_evf_selected_gamma import Scenario, component_modules
from test_photo_look_apply import ap, cp


def replay(modules, fault):
    s = Scenario(*modules, boot_peer=(fault != 'not_ready'))
    h = s.ap
    build_id, native_only = 11, 2
    if fault == 'mismatch':
        h.bad_identity_op = build_id
    elif fault in ('lost', 'silent'):
        h.lose_reply_op = build_id
    if fault != 'not_ready':
        s.refresh(None, 2)
    assert h.request(ap.REQ_PREVIEW, 0) == native_only
    assert h.rpc_log == [build_id]
    if fault == 'not_ready':
        s.cp.call(s.cp.syms['a9clut_cp_boot_init'])
        s.refresh(None, 2)
    if fault != 'silent':
        h.lose_reply_op = h.bad_identity_op = None
    assert h.request(ap.REQ_PREVIEW, 1) == native_only and h.rpc_log == [build_id]
    h.seconds += 6
    # Exiting or restoring defaults must not consume a retry.
    h.request(ap.REQ_OFF)
    assert h.rpc_log == [build_id]
    before = dict(h.internal_fs)
    result = h.request(ap.REQ_PREVIEW, 1)
    if fault in ('not_ready', 'lost'):
        assert result == 0, (fault, result, h.rpc_log)
        assert h.rpc_log[:3] == [build_id, build_id, cp.OP_BEGIN]
        s.refresh(1, 2)
        s.check_mode2(s.records[1])
    else:
        assert result == native_only
        h.seconds += 60
        assert h.request(ap.REQ_PREVIEW, 0) == native_only
        assert h.rpc_log == [build_id] * (1 if fault == 'mismatch' else 2)
    assert h.internal_fs == before
    print(f'{fault}: {h.rpc_log.count(build_id)} build ID request(s), final preview status {result}')


if __name__ == '__main__':
    modules = component_modules(Path(sys.argv[1]))
    for fault in ('not_ready', 'lost', 'silent', 'mismatch'):
        replay(modules, fault)
