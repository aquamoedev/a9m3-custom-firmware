"""Run an interleaved ordinary mode send against source or read-back components."""
import argparse
from pathlib import Path
import struct
import tempfile

from still_send_scope import OrdinarySend, SEND
from test_evf_selected_gamma import Scenario, ap, scenario_modules


def main(directory=None):
    with tempfile.TemporaryDirectory() as tmp:
        setup=Scenario(*scenario_modules(Path(tmp),directory))
        h=setup.ap
        if directory is None:
            gate,mode=None,None
        else:
            with (directory/'lib/appFw.so').open('rb') as f:
                f.seek(SEND); gate=f.read(4)
                f.seek(0x31c9590); mode=f.read(4)
        probe=OrdinarySend(h,gate,mode)
        defaults=(0,0,0,0,0,4,3,1)
        edits=((3,-2,1,0,-3,2,0,0),(-4,3,-2,2,2,-2,-1,3))
        actual=[tuple(x+y for x,y in zip(defaults,d)) for d in edits]
        def select(index):
            edit=h.scratch+0x2100
            h.mu.mem_write(edit,struct.pack('<8hHH',*edits[index],100,0))
            assert h.request(ap.REQ_PREVIEW,index,0,edit)==0
            look=h.scratch+0x6000
            if 'a9clut_ap_frame_selection' in h.syms:
                assert h.call('a9clut_ap_frame_selection',look,0)==1
            else: assert h.call('a9clut_ap_frame_look',look)==1
            assert struct.unpack('<8h',h.mu.mem_read(look+16,16))==actual[index]
        select(0)
        # One immutable source snapshot for the entire native send, even if
        # B is confirmed while A's native caller is still on its own stack.
        a=probe.run(actual[0],during=lambda:select(1))
        b=probe.run(actual[1])
        assert a!=b and a[0x1c0:0x1cc]==b[0x1c0:0x1cc]
        # The scope for the old stack address ends at native return.
        probe.run(actual[1],ordinary=False,apply=False)
        probe.run(actual[1],selector=11,base=11,apply=False)
        probe.run(actual[1],selector=10,base=0,apply=False)
        probe.run(actual[1],during=lambda:h.call('a9clut_hook_power_quiesce'),apply=False)
        print('[PASS] ACROS/Velvia menu edits at stock CP receiver: A already in flight, next B, '
              'unrelated mode, FL3, custom ST and standby; native style record preserved')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--components',type=Path)
    main(p.parse_args().components)
