"""Replay the same factory settings with different observed outer source states.

The original code supplies the look pair, gate and unrelated settings word.
The outer object is a fixture, not a claim about an actual camera menu event.
"""
import argparse
import struct
from pathlib import Path

from factory_still_source_origin import (CALL, GATE, OTHER_IN_SETTINGS, OTHER_WORD,
        OUTER_SIZE, SETTINGS_SIZE, FactoryStillSourceOrigin)
from test_evf_selected_gamma import Scenario, component_modules
from test_native_still_controls import Local, DOWN, OK, ap
from still_send_scope import X, SP, PC


RAW = struct.pack('<8b', -3,1,0,2,-1,3,2,1)
ST = struct.pack('<8b', 0,0,0,0,0,4,3,1)
RETVAL = 0x123456789


def run(folder, profile):
    combined = profile == 'combined'
    legacy = profile == 'legacy-scalar'
    if combined:
        demo = Scenario(*component_modules(folder))
        h = demo.ap
        assert h.request(ap.REQ_PREVIEW,0) == 0
    else:
        elf = ap.parse_ap_elf(folder/'a9clut_scalars.elf')
        look = (ap.ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes()
        h = Local(*elf,0x10000000,{'a.json':look})
        assert h.request(ap.REQ_SCAN) == h.request(ap.REQ_IMPORT,0) == 0
        assert h.call('a9clut_ui_open_selector') == 0
        h.key(DOWN); h.key(OK); h.finish()
        assert h.values() == struct.unpack('<8b', ST)

    factory = FactoryStillSourceOrigin()
    mu = h.mu
    root = 0x06200000
    mu.mem_map(root,0x11000)
    src,status,out = (h.scratch+n for n in (0x18000,0x19000,0x6200))
    entry = h.bias+CALL
    inner = h.bias+h.syms['clut_orig_still_batch_entry']
    for pc in (entry,inner):
        if not any(a<=pc<=b for a,b,_ in mu.mem_regions()):
            mu.mem_map(pc&~0xfff,0x1000)
    with (folder/'lib/appFw.so').open('rb') as f:
        f.seek(CALL); branch = f.read(4)
    destination = h.bias+h.syms['a9clut_enter_still_settings']
    assert branch == struct.pack('<I',0x94000000|(((destination-entry)//4)&0x3ffffff))
    mu.mem_write(entry,branch)
    seed = bytearray(SETTINGS_SIZE)
    struct.pack_into('<II',seed,0x678,0,1)  # isolate the carrier veto under normal 0x4044 code 0
    seed[0x6a4:0x6ac] = RAW
    seed[0x1c:0x20] = bytes([0xa5])*4

    def inspect_source(gate, other, *, carriers=None):
        outer = bytearray(OUTER_SIZE)
        value,_ = factory.sample_constructor_gate(gate,initial_value=1 if gate==0 else 0)
        assert value == gate
        struct.pack_into('<I',outer,GATE,value)
        struct.pack_into('<I',outer,OTHER_WORD,other)
        sample = factory.replay(bytes(outer),settings_seed=bytes(seed))
        assert sample.look_pair == (0,0) and sample.outer_gate_at_call == sample.later_short_settings_word == gate
        assert struct.unpack_from('<I',sample.settings,OTHER_IN_SETTINGS) == (other,)
        assert sample.settings[0x1c:0x20] == bytes([0xa5])*4
        mu.mem_write(root,bytes(outer)); mu.mem_write(src,sample.settings); mu.mem_write(status,bytes(4))
        regs = (root,root+0xf000) if carriers is None else carriers
        saved_sp = h.stack_top-0x400
        for reg,val in zip((X[21],X[20],X[0],X[1],SP),(*regs,src,status,saved_sp)):
            mu.reg_write(reg,val)
        before = len(h.rpc_log),len(h.registered_jobs),dict(h.internal_fs)
        mu.emu_start(entry,inner,count=6000)
        assert mu.reg_read(PC)==inner and (mu.reg_read(X[0]),mu.reg_read(X[1]))==(src,status)
        eligible = legacy or (carriers is None and gate!=1)
        seen = bytes(mu.mem_read(src,len(sample.settings)))
        expected = bytearray(sample.settings)
        if eligible and not combined: expected[0x6a4:0x6ac]=ST
        assert seen == expected,(profile,gate,other,regs,seen[0x6a4:0x6ac],expected[0x6a4:0x6ac])
        seq, = struct.unpack_from('<I',sample.settings)
        guard = bytes([0xcd])*64
        if combined:
            parked=mu.context_save()
            h.stack_top-=0x8000
            try:
                mu.mem_write(out-4,guard)
                assert h.call('a9clut_ap_still_identity',src,seq,out) == int(eligible)
                actual=bytes(mu.mem_read(out-4,64))
                if eligible:
                    assert actual[0:4]==actual[-4:]==guard[:4] and actual[4:-4]!=guard[4:-4]
                else: assert actual==guard
            finally:
                h.stack_top+=0x8000
                mu.context_restore(parked)
        mu.mem_write(status,struct.pack('<I',0x31415926))
        mu.reg_write(X[0],RETVAL)
        lr=mu.reg_read(X[30])
        if lr != entry+4:
            mu.emu_start(lr,entry+4,count=1000)
            assert mu.reg_read(PC)==entry+4
        if not legacy: assert mu.reg_read(X[0])==RETVAL
        assert (mu.reg_read(X[21]),mu.reg_read(X[20]),mu.reg_read(SP))==(*regs,saved_sp)
        assert bytes(mu.mem_read(src,SETTINGS_SIZE))==sample.settings
        assert bytes(mu.mem_read(status,4))==struct.pack('<I',0x31415926)
        if combined:
            mu.mem_write(out-4,guard)
            assert h.call('a9clut_ap_still_identity',src,seq,out)==0 and bytes(mu.mem_read(out-4,64))==guard
        assert (len(h.rpc_log),len(h.registered_jobs),h.internal_fs)==before
        return sample.settings

    for other in (0,1):
        assert inspect_source(0,other)==inspect_source(1,other)==inspect_source(2,other)
    if not legacy:
        for bad in ((0,0xf000),(root,0),(root+1,root+0xf001),
                    (root,root+0xf008),(0xffffffffffff0ff8,0xfffffffffffffff8)):
            inspect_source(0,1,carriers=bad)
    print(f'[PASS] {profile}: identical stock settings with gates 0/1/2 and two unrelated settings values; '
          + ('legacy image borrows all three' if legacy else 'uncertain carriers preserve factory behavior'))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('profile',choices=('scalar','combined','legacy-scalar'))
    p.add_argument('folder',type=Path)
    args=p.parse_args()
    run(args.folder,args.profile)
