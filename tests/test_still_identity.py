"""Model a known association between an AP settings job and a CP capture.

The handoff and exact native snapshot association are supplied by this
fixture. The factory 0x4063 still packet stays unchanged apart from the
existing scalar edits; there is no new wire record, pixel or device result.
"""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import tempfile

from factory_ordinary_creation import capture_comparison
from factory_capture_publication import FactoryCapturePublication, SOURCE, PAYLOAD_BYTES
from factory_still_batch_receive import SETTINGS
from still_send_scope import OrdinarySend, SEND
from test_evf_selected_gamma import component_modules
from test_photo_task_binding import (APWithCP, CP_CAPTURE_ST, CapturePoolReplay, DESC, FILES,
                                    ROOT, SnapshotLook, ap, cp)


IDENTITY = struct.Struct('<Q4I32s')  # AP source sequence; NOT a CP capture ID
SEQ = 0x57210395                   # deliberate collision between ordinary A/B settings
DEFAULTS = (0, 0, 0, 0, 0, 4, 3, 1)


def exercise(tmp, directory=None, *, color_space_gate=False):
    color_space_gate = directory is None or color_space_gate
    raws = [(ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes() for name in FILES]
    for raw, sha in zip(raws, FILES.values(), strict=True):
        assert hashlib.sha256(raw).hexdigest() == sha
    docs = [json.loads(raw) for raw in raws]
    payload_sha = [bytes.fromhex(ap.m1.look_v2.runtime_hash(d)) for d in docs]
    assert all(d['payload_sha256'] == s.hex() for d,s in zip(docs,payload_sha,strict=True))
    assert payload_sha[0] != payload_sha[1]
    # This CP link deliberately includes the separate task adapter; the
    # version installed into the research component pair does not call it.
    peer = cp.CpUnicornHarness(*cp.inspect_elf(cp.build_cp_elf(tmp, photo_tasks=True)), synthetic_gamma=True)
    if directory:
        _, a = component_modules(directory)
        with (directory/'lib/appFw.so').open('rb') as f:
            f.seek(SEND); gate = f.read(4)
            f.seek(0x31c9590); entry = f.read(4)
    else:
        a = ap.parse_ap_elf(ap.build_ap_m3_elf(tmp))
        gate = entry = None
    h = APWithCP(*a,0x10000000,dict(zip(('a.json','b.json'),raws,strict=True)))
    h.peer = peer
    peer.call(peer.syms['a9clut_cp_boot_init'])
    assert h.request(ap.REQ_SCAN) == 0
    for i in range(2):
        assert h.request(ap.REQ_IMPORT,i,i) == 0
    scope = OrdinarySend(h,gate,entry)
    source, out = h.scratch+0x18000, h.scratch+0x6200
    fill = bytes(range(IDENTITY.size+8))

    def read_identity(expected=None, obj=source, seq=SEQ):
        h.mu.mem_write(out-4,fill)
        before = (len(h.rpc_log),len(h.registered_jobs),dict(h.internal_fs))
        ok = h.call('a9clut_ap_still_identity',obj,seq,out)
        after = bytes(h.mu.mem_read(out-4,len(fill)))
        assert (len(h.rpc_log),len(h.registered_jobs),h.internal_fs) == before
        if expected is None:
            assert ok == 0 and after == fill
            return
        assert ok == 1 and after[:4] == fill[:4] and after[-4:] == fill[-4:]
        ticket = after[4:-4]
        assert IDENTITY.unpack(ticket) == expected
        return ticket

    def select(i):
        assert h.request(ap.REQ_PREVIEW,i) == 0
        status,bank,marker,gen = peer.send_rpc(cp.OP_STATUS,0x8100+i)
        assert status == 0 and gen and marker == 0xc0+bank
        return gen,SEQ,1,bank,100,payload_sha[i]

    looks = [select(0)]
    received = []
    tags = []
    def collect(index):
        received.append(read_identity(looks[index]))
        if 'a9clut_ap_still_selection' in h.syms:
            assert h.call('a9clut_ap_still_selection',source,SEQ,out) == 1
            selection = bytes(h.mu.mem_read(out,80))
            assert selection[:56] == received[-1]
            tags.append(struct.unpack_from('<II16s',selection,56))
    def collect_a():
        collect(0)
        looks.append(select(1))
        assert read_identity(looks[0]) == received[0]
        read_identity(seq=SEQ+1)
        twin = h.scratch+0x1c000
        h.mu.mem_write(twin,bytes(h.mu.mem_read(source,0xd88)))
        read_identity(obj=twin)
        for offset in ((0,0xf0,0xf4,0x678,0x67c) if color_space_gate else (0,0xf0,0xf4)):
            before = bytes(h.mu.mem_read(source+offset,4))
            h.mu.mem_write(source+offset,bytes([before[0]^1])+before[1:])
            read_identity()
            h.mu.mem_write(source+offset,before)
        if color_space_gate:
            for offset in (0x678,0x67c):
                before=bytes(h.mu.mem_read(source+offset,4))
                h.mu.mem_write(source+offset,b'\xff'*4)
                read_identity()
                h.mu.mem_write(source+offset,before)
        assert read_identity(looks[0]) == received[0]

    read_identity()
    if color_space_gate:
        scope.run(DEFAULTS,sequence=SEQ,space=1,during=lambda: read_identity(looks[0]))
        def excluded_on_entry():
            read_identity()
            # Becoming eligible after entry cannot mint a source record.
            h.mu.mem_write(source+0x67c,struct.pack('<I',1))
            read_identity()
            h.mu.mem_write(source+0x67c,bytes(4))
        scope.run(DEFAULTS,sequence=SEQ,hlg=0,apply=False,during=excluded_on_entry)
    a_packet = scope.run(DEFAULTS,sequence=SEQ,during=collect_a)
    read_identity()  # returned scope; same mapped address, contents and sequence
    def collect_b():
        collect(1)
        assert h.request(ap.REQ_OFF) == 0
        assert read_identity(looks[1]) == received[1]
    b_packet = scope.run(DEFAULTS,sequence=SEQ,during=collect_b)
    read_identity()
    assert a_packet == b_packet and received[0] != received[1]
    # Move the real bytes written by the nine original handlers across the
    # VM boundary. Other receiver commands remain stubbed (fresh zero RAM).
    assert SETTINGS == SOURCE
    rx = [scope.native.receive(packet) for packet in (a_packet,b_packet)]
    assert rx[0].settings_payload == rx[1].settings_payload
    assert len(rx[0].settings_payload) == PAYLOAD_BYTES
    for batch in rx:
        assert len(batch.writes)==9 and batch.outer_sequence==SEQ
        for write in batch.writes:
            start=write.address-SOURCE
            assert batch.settings_payload[start:start+len(write.stored)]==write.stored
    publisher = FactoryCapturePublication()
    for opts in ({}, {'selector':10,'base':0}):
        if opts: select(1)
        scope.run(DEFAULTS,sequence=SEQ,apply=False,during=read_identity,**opts)
    scope.run(DEFAULTS,sequence=SEQ,apply=False,during=lambda:(
        h.call('a9clut_hook_power_quiesce'),read_identity()))

    base, book = 0x12345000,peer.SCRATCH+0x10000
    pool = CapturePoolReplay(peer,book,base)
    pool.activate(base,2)
    owners = {}
    # This mapping is supplied by the fixture, not by a production handoff.
    # AP produced both sends with the SAME source sequence. CP's request IDs
    # are independent. Bind in reverse to reject any implicit FIFO mapping.
    # One CP number coincides with both AP numbers. A raw record for A must
    # not be accepted for B just because both use this integer.
    for i,capture_id in ((1,SEQ),(0,0xff210000)):
        source_record = received[i]
        assert struct.unpack_from('<I',source_record,8) == (SEQ,)
        task = pool.take_native()
        publisher.stage(rx[i].settings_payload)
        production = publisher.publish(capture_id)
        snap = production.published
        assert (snap.state,snap.capture_id,snap.payload)==(1,capture_id,rx[i].settings_payload)
        take, site, keep = capture_comparison(pool.FRAME,task,capture_id,snap.capture_id,refresh=0)
        assert pool.begin(take)
        pool.mu.mem_write(pool.site,struct.pack('<8I',*site))
        # Submitting the AP record as though its source ID were the capture
        # ID must not qualify this CP creation even with a valid SHA and bank.
        pool.mu.mem_write(pool.identity,received[1-i])
        assert pool.creation_event('snapshot_observed',pool.site,pool.identity)
        assert pool.creation_event('source_observed',*keep)
        assert not pool.acquired(task,pool.image(task)), 'CP accepted an AP record for the other look'
        # Begin a fresh fixture creation; acquisition consumes a comparison.
        assert pool.begin(take)
        # The external association is still supplied here. Decode the AP
        # result and explicitly construct the CP provider's distinct type.
        generation,ap_seq,direct,bank,strength,sha = IDENTITY.unpack(source_record)
        assert ap_seq == SEQ and direct == 1
        if not tags:
            assert pool.observe(site,None) and not pool.acquired(task,pool.image(task))
            pool.release_native(task,registered=False)
            assert publisher.release(capture_id).state == 0
            continue
        associated = SnapshotLook(generation,snap.capture_id,CP_CAPTURE_ST,bank,strength,sha,*tags[i])
        pool.mu.mem_write(pool.identity,associated.encode())
        assert pool.creation_event('snapshot_observed',pool.site,pool.identity)
        assert not pool.acquired(task,pool.image(task)), 'comparison alone licensed an unobserved color source'
        _,_,refresh = capture_comparison(pool.FRAME,task,capture_id,snap.capture_id,refresh=1)
        # Identical settings bytes and matching IDs still permit a source switch.
        # Once current settings won, a replay of the other edge cannot undo it.
        assert pool.begin(take)
        assert pool.creation_event('snapshot_observed',pool.site,pool.identity)
        assert pool.creation_event('source_observed',*refresh)
        assert not pool.creation_event('source_observed',*keep)
        assert not pool.acquired(task,pool.image(task))
        assert pool.begin(take)
        assert pool.creation_event('snapshot_observed',pool.site,pool.identity)
        for unrelated in ((keep[0]+8,task,keep[2]),(keep[0],task+4,keep[2])):
            assert not pool.creation_event('source_observed',*unrelated)
        assert pool.creation_event('source_observed',*keep)
        ticket = pool.acquired(task,pool.image(task))
        assert ticket and pool.call('bind_st',ticket,task)
        owners[i] = (ticket,task)
        assert publisher.release(capture_id).state == 0
    if not tags:
        print('[PASS] Legacy AP did not supply library identity; neither task acquired a look.')
        return
    for i in (1,0,1,0):
        ticket,task = owners[i]
        ptr = pool.call('lookup',ticket,task+DESC)
        assert ptr
        model = ap.m1.BankPayload.from_buffer_copy(peer.mu.mem_read(ptr,ctypes.sizeof(ap.m1.BankPayload)))
        native = ap.m1.look_v2.compile_native(docs[i])
        assert bytes(model.photo_cc1) == native['photo'][:48]
        assert bytes(model.photo_blk13) == native['photo'][48:624]
        assert bytes(model.photo_grid) == native['grids']['photo']
        for col,rec in enumerate(model.photo_gamma):
            assert bytes(rec) == native['photo'][624+572*col:1196+572*col]+struct.pack('<I',2)
    for ticket,task in owners.values():
        pool.release_native(task,registered=True)
        assert not pool.call('lookup',ticket,task+DESC)
    print('[PASS] AP identity survives identical ordinary packets. CP rejects the other look\'s '
          'AP record even when both IDs coincide; '
          'two independently identified fixture captures retain matching ACROS / Velvia tables.')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--components', type=Path, help='use AP read back from this research build')
    parser.add_argument('--color-space-gate', action='store_true',
                        help='also require the new 0x4044 gate in a read-back AP')
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        exercise(Path(d),args.components,color_space_gate=args.color_space_gate)
