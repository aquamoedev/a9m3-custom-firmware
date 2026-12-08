"""Replay optional CP replies (and optionally a legacy control) on linked ELFs.

No cross-compile, stock Gamma image, or device is required. Native OSAL is a
fault-injected stand-in; these checks concern the real CP caller's behavior.
"""
import argparse
import struct
from pathlib import Path

import test_a9clut_cp_unicorn as cp


SENT = ['msg_alloc', 'msg_set_source', 'msg_send']


def ordinary(h):
    old = len(h.stock_fallthroughs)
    checks = h.size_checks
    result = h.receive_ipc(struct.pack('<BBHI', 5, 0, 0x402f, 0))
    assert result == 0x5555 and h.stock_fallthroughs[old:] == ['stock_ipc']
    assert h.size_checks == checks and not h.reply_events and not h.replies


def machine(path):
    h = cp.CpUnicornHarness(*cp.inspect_elf(path), synthetic_gamma=True)
    h.call(h.syms['a9clut_cp_boot_init'])
    return h


def legacy(path):
    h = machine(path)
    assert h.send_rpc(cp.OP_PING, 1) == (0, 0xffffffff, 0, 0)
    assert h.reply_events == ['send_reply']
    ordinary(h)
    print('[PASS] Legacy reply helper delivered PING; next ordinary IPC fell through')


def optional(path):
    h = machine(path)
    assert h.send_rpc(cp.OP_PING, 1) == (0, 0xffffffff, 0, 0)
    assert h.reply_events == SENT and not h.reply_owned
    ordinary(h)

    # BEGIN changes real state (reserving a generation) before replying. Count
    # the real reservation, not dispatch entries, and continue the transfer at
    # the first byte rather than resending BEGIN after the missing ACK.
    reserves = []
    entry = h.syms['p6c_reserve'] & ~1
    h.mu.hook_add(cp.uc.UC_HOOK_CODE, lambda *_: reserves.append(1), begin=entry, end=entry)
    for seq, (fault, events) in enumerate((('alloc', ['msg_alloc']),
                                           ('send', SENT + ['msg_release'])), start=1):
        h.reply_fault = fault
        start = len(h.stock_fallthroughs)
        begin = struct.pack('<BBHIIIIIII', 5, cp.OP_BEGIN, cp.A9CLUT_IPC_API_ID,
                            cp.A9CLUT_RPC_MAGIC, seq * 10, 5968, 0, 0, 0, 0)
        assert h.receive_ipc(begin) == 1  # consumed even without an ACK
        assert h.reply_events == events and not h.replies and not h.reply_owned
        assert len(reserves) == seq and len(h.stock_fallthroughs) == start
        ordinary(h)  # same VM, fault still enabled
        h.reply_fault = None
        assert h.send_rpc(cp.OP_WRITE, seq * 10 + 1, 0, 1, payload=b'x')[0] == 0
        assert h.reply_events == SENT and len(reserves) == seq
        assert h.send_rpc(cp.OP_ABORT, seq * 10 + 2)[0] == 0
    print('[PASS] No-wait alloc failure: one attempt; send failure: one release; '
          'send success: ownership transferred. Ordinary IPC continued and BEGIN applied once.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('optional_elf', type=Path, help='linked CP with the no-wait reply path')
    parser.add_argument('--legacy-elf', type=Path, help='older linked CP with the stock send_reply helper')
    args = parser.parse_args()
    optional(args.optional_elf)
    if args.legacy_elf is not None:
        legacy(args.legacy_elf)
