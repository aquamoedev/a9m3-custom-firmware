"""Research only: carry a photo source inside one *copy* of an ordinary batch.

Python models the experimental tag, the shared epoch and a CP-side directory.
The shipped AP projection supplies the selected identity; the paired CP supplies
its own publication for the directory. Never ship, send or write a camera image.
The original native replay skips non-color handlers and stops before outer
post-processing. Equality here does not establish spare bytes on the device.
"""
import argparse
import hashlib
import struct
import zlib
from pathlib import Path
from factory_still_batch_receive import COLORS, PACKET_SIZE
from factory_live_origin_receive import LiveOriginReceiver, native_style
from still_send_scope import OrdinarySend, SEND
from test_evf_selected_gamma import Scenario, component_modules, ap
from test_still_identity import DEFAULTS, SEQ

# Nine trailing 3-byte spans. The projector already requires zeros here.
OFFSETS=tuple(start+i for _,_,start,*_ in COLORS for i in (9,10,11))
assert len(set(OFFSETS))==27
MAGIC=b'PS\x01'  # no high bit: must not parse as the live activation serial

def pin(record):
    assert len(record)==72
    return hashlib.sha256(b'A9M3:photo-source:v1\0'+record).digest()[:16]

def tag(batch, epoch, record):
    if len(batch)!=PACKET_SIZE or any(batch[i] for i in OFFSETS):
        raise ValueError('not eligible: occupied bytes or wrong packet size')
    if record is None: return batch
    prefix=MAGIC+struct.pack('<I',epoch)+pin(record)
    token=prefix+struct.pack('<I',zlib.crc32(prefix+batch))
    out=bytearray(batch)
    for i,b in zip(OFFSETS,token,strict=True): out[i]=b
    return bytes(out)

def unpack(batch, epoch, directory):
    if len(batch)!=PACKET_SIZE: return 'unknown',None,None
    token=bytes(batch[i] for i in OFFSETS)
    if not any(token): return 'native',None,batch
    if token[:7]!=MAGIC+struct.pack('<I',epoch): return 'unknown',None,None
    clean=bytearray(batch)
    for i in OFFSETS: clean[i]=0
    if zlib.crc32(token[:-4]+clean)!=int.from_bytes(token[-4:],'little'): return 'unknown',None,None
    alternatives=directory.get(token[7:23],set())
    if len(alternatives)!=1: return 'unknown',None,None
    return 'recipe',next(iter(alternatives)),bytes(clean)

def run(folder):
    c,a=component_modules(folder)
    s=Scenario(c,a); h,p=s.ap,s.cp
    with (folder/'lib/appFw.so').open('rb') as f:
        f.seek(SEND); gate=f.read(4); f.seek(0x31c9590); entry=f.read(4)
    sender=OrdinarySend(h,gate,entry); epoch=43; directory={}
    def choose(slot):
        assert h.request(ap.REQ_PREVIEW,slot)==0
        addr=p.SCRATCH+0x4100
        assert p.call(p.syms['a9clut_cp_read_selection'],addr)
        raw=bytes(p.mu.mem_read(addr,72)); assert int.from_bytes(raw[48:52],'little')==slot
        directory.setdefault(pin(raw),set()).add(raw)
        return raw
    acros=choose(0); to_b=[]
    first=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,capture_applied=True,
                     during=lambda:to_b.append(choose(1)))
    velvia,=to_b
    def applied():
        raw=sender.applied
        return None if raw is None else raw[:8]+raw[16:]
    assert applied()==acros
    a_wire=tag(first,epoch,applied())
    second=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,capture_applied=True)
    assert applied()==velvia
    b_wire=tag(second,epoch,applied())
    native=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,source_gate=1,
                      apply=False,capture_applied=True)
    assert applied() is None and first==second==native and a_wire!=b_wire
    assert tag(native,epoch,None)==native and unpack(native,epoch,directory)==('native',None,native)
    rx=LiveOriginReceiver(p,(folder/'cp/cpapp-b.bin').read_bytes())
    serial=h.call('a9clut_ap_live_serial',h.scratch+0x6800)
    assert 0<serial<=0x7fffff
    live_tag=bytes((0x80|(serial>>16),(serial>>8)&255,serial&255))
    for wire in (a_wire,b_wire):
        assert rx.receive(native_style(SEQ,tag=live_tag))  # live is eligible on entry
        assert not rx.receive(wire[0x1c0:0x1cc],batch=True)
        assert not rx.receive(wire[0x1c0:0x1cc])  # not a valid live tag even if delivered separately
    assert h.request(ap.REQ_OFF)==0
    assert not p.call(p.syms['a9clut_cp_read_selection'],p.SCRATCH+0x4100)
    for wire,want in ((b_wire,velvia),(a_wire,acros)):
        assert unpack(wire,epoch,directory)==('recipe',want,native)
        assert not rx.receive(wire[0x1c0:0x1cc],batch=True)
        # Unstripped native leaf writes vs clean control; does NOT exercise
        # all native consumers of the input or establish their compatibility.
        reads=[]
        base=sender.native.receive(native)
        experimental=sender.native.receive(wire,on_packet_read=lambda pc,start,size: reads.append((pc,start,size)))
        consumed={i for _,start,size in reads for i in range(start,start+size)}
        assert all(start+8 in consumed for _,_,start,*_ in COLORS)
        assert not set(OFFSETS) & consumed, 'tag spans were read on this audited path'
        print('Executed path read',len(consumed),'distinct batch offsets; overlaps with tag:',
              sorted(set(OFFSETS) & consumed))
        assert base.writes==experimental.writes and base.settings_payload==experimental.settings_payload
        assert base.dispatch_order==experimental.dispatch_order
        assert unpack(wire,epoch+1,directory)[0]=='unknown' and unpack(wire,epoch,{})[0]=='unknown'
        conflict={pin(want):{acros,velvia}}
        assert unpack(wire,epoch,conflict)[0]=='unknown'
        for where in (OFFSETS[-1],0x1c8,4,0xa4f):
            bad=bytearray(wire);bad[where]^=1
            assert unpack(bad,epoch,directory)[0]=='unknown'
    busy=bytearray(native);busy[OFFSETS[-1]]=1
    try: tag(bytes(busy),epoch,acros)
    except ValueError: pass
    else: raise AssertionError('overwrote occupied stock bytes')
    print('Research copy: 2 identical native batches + 1 veto; reverse decoding after Off: Velvia, ACROS, native.')
    print('Full 72-byte identities match both processors; removing the tag recovers all 2640 bytes.')
    print('Nine native writes unchanged; stale epoch, absent/ambiguous identity, corruption and occupied spans rejected.')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('components',type=Path);run(parser.parse_args().components)
