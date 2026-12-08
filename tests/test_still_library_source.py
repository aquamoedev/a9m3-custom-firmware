"""Move a recipe to another library slot during a still send. No exposure is simulated."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import uuid

from still_send_scope import OrdinarySend, SEND
from test_evf_selected_gamma import scenario_modules
from test_photo_look_apply import APWithCP, ap, cp
from test_still_identity import DEFAULTS, SEQ, FILES, ROOT, IDENTITY


def exercise(tmp, directory=None, legacy=False):
    c,a=scenario_modules(tmp,directory)
    raw=(ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes()
    assert hashlib.sha256(raw).hexdigest()==FILES['acros']
    first=json.loads(raw)
    second=dict(first,id='caced000-1234-4567-8999-123456789abc',revision=17,name='ACROS alias')
    second=ap.m1.look_v2.seal(second)
    assert second['payload_sha256']!=first['payload_sha256']
    host=APWithCP(*a,0x10000000,{'a.json':raw,'b.json':ap.m1.look_v2.encode(second)})
    peer=host.peer=cp.CpUnicornHarness(*c)
    peer.call(peer.syms['a9clut_cp_boot_init'])
    assert host.request(ap.REQ_SCAN)==0
    for candidate,slot in ((0,3),(1,1)):
        assert host.request(ap.REQ_IMPORT,slot,candidate)==0
    gate=entry=None
    if directory:
        with (directory/'lib/appFw.so').open('rb') as f:
            f.seek(SEND); gate=f.read(4)
            f.seek(0x31c9590); entry=f.read(4)
    scope=OrdinarySend(host,gate,entry)
    src,out=host.scratch+0x18000,host.scratch+0x6200
    def query(name,size,eligible=True):
        fill=b'\xa5'*(size+8)
        host.mu.mem_write(out-4,fill)
        assert host.call(name,src,SEQ,out)==int(eligible)
        data=bytes(host.mu.mem_read(out-4,len(fill)))
        if not eligible:
            assert data==fill
        assert data[:4]==data[-4:]==fill[:4]
        return data[4:-4]

    records=[]
    def read(doc,slot):
        table=query('a9clut_ap_still_identity',IDENTITY.size)
        if not legacy:
            tag=struct.pack('<II16s',slot,doc['revision'],uuid.UUID(doc['id']).bytes)
            assert query('a9clut_ap_still_selection',80)==table+tag
        return table
    checked = 'a9clut_cp_read_selection' in peer.syms
    def cp_read(table, doc, slot):
        if not checked: return
        dest=peer.SCRATCH+0x7000
        before=b'\xa5'*72
        peer.mu.mem_write(dest,before)
        assert peer.call(peer.syms['a9clut_cp_read_selection'],dest)==(table is not None)
        actual=bytes(peer.mu.mem_read(dest,72))
        expected=before if table is None else (table[:8]+table[16:] +
            struct.pack('<II16s',slot,doc['revision'],uuid.UUID(doc['id']).bytes))
        assert actual==expected
    def switch():
        records.append(read(first,3))
        cp_read(records[0],first,3)
        assert host.request(ap.REQ_PREVIEW,1)==0
        assert host.request(ap.REQ_DELETE,0,1<<3)==0
        assert host.request(ap.REQ_SCAN)==0
        assert host.request(ap.REQ_IMPORT,15,0)==0
        host.rpc_log.clear()
        assert host.request(ap.REQ_PREVIEW,15)==0 and host.rpc_log==[cp.OP_SELECT]
        assert read(first,3)==records[0]
        cp_read(records[0],first,15)
    assert host.request(ap.REQ_PREVIEW,3)==0
    a_packet=scope.run(DEFAULTS,sequence=SEQ,during=switch)
    b_packet=scope.run(DEFAULTS,sequence=SEQ,during=lambda: records.append(read(first,15)))
    assert a_packet==b_packet and records[0]==records[1]
    assert IDENTITY.unpack(records[0])[-1]==bytes.fromhex(first['payload_sha256'])
    if not legacy:
        query('a9clut_ap_still_selection',80,False)
        assert host.request(ap.REQ_PREVIEW,1)==0
        scope.run(DEFAULTS,sequence=SEQ,during=lambda: read(second,1))
        scope.run(DEFAULTS,sequence=SEQ,hlg=0,apply=False,
                  during=lambda: query('a9clut_ap_still_selection',80,False))
    if checked:
        assert host.request(ap.REQ_PREVIEW,15)==0
        gen,_,_,bank,strength,digest=IDENTITY.unpack(records[0])
        tag=struct.pack('<II16s',15,first['revision'],uuid.UUID(first['id']).bytes)
        for bad, status in ((b'',-1),(struct.pack('<I',16)+tag[4:],-1),
                            (tag[:4]+struct.pack('<I',first['revision']+1)+tag[8:],-3),
                            (tag[:-1]+bytes([tag[-1]^1]),-3)):
            assert peer.send_rpc(ap.OP_LIBRARY_SELECT,91,bank,strength,gen & 0xffffffff,
                                 gen >> 32,digest+bad)[0]==status
            cp_read(records[0],first,15)
        # Legacy API explicitly selects a table without a library source.
        assert peer.send_rpc(cp.OP_SELECT,92,bank,strength,gen & 0xffffffff,
                             gen >> 32,digest)[0]==0
        cp_read(None,None,None)
        assert host.request(ap.REQ_PREVIEW,15)==0
        cp_read(records[0],first,15)
        peer.call(peer.syms['a9clut_cp_boot_init'])
        cp_read(None,None,None)
    print('[PASS] Identical CP bank/generation, digest, AP sequence and factory packet; '+
          ('old observation cannot identify the selected slot' if legacy else
           'each AP scope retains its selected slot, recipe UUID and revision across a switch'))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--components',type=Path)
    parser.add_argument('--legacy',action='store_true',help='reproduce the ambiguity on an older AP')
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        exercise(Path(d),args.components,args.legacy)
