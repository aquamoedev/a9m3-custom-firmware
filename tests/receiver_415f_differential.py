"""Nonzero 415F categories in the bounded shared receiver, not a camera mode.
No padding normalization: retain the exact settings/write differences if any.
Wire tagging is a fixture oracle; directory/preparation/native consumers execute.
"""
from audit_batch_pre_callbacks import inventory
from audit_still_inline_identity import tag
from receiver_prepared_batch import check
from audit_415f_record_copies import DEST
import struct


def run(peer,clean,epoch,identity):
    _,rows=inventory();record,= [r for r,_,_ in rows if r.command==0x415f]
    results=[]
    for left,right in ((1,0),(0,1),(1,1),(4,5),(6,6)):
        body=bytearray(clean);off=record.packet_offset+8
        body[off:off+12]=bytes((left,0x11,2,3,4,5,right,0x22,7,8,9,10))
        body=bytes(body);wire=tag(body,epoch,identity)
        for poison in (0,0xa5):
            native=check(peer,body,body,direct=True,stack_fill=poison)
            prepared=check(peer,wire,body,stack_fill=poison)
            changes=[(hex(i),a,b) for i,(a,b) in enumerate(zip(native[0],prepared[0])) if a!=b]
            assert native==prepared,(left,right,poison,changes)
            # Independently validate the initialized members, without dropping
            # padding from the equality above. Later records can overwrite slots.
            expected={}
            for category,values in ((left,(0x11,2,3,4,5)),(right,(0x22,7,8,9,10))):
                if category:
                    expected[DEST[category]]=values
                    if category>=4:expected[0xde0]=values
            for dest,values in expected.items():
                assert prepared[0][dest]==values[0]
                assert prepared[0][dest+4:dest+20]==struct.pack('<4I',*values[1:])
            assert sum(cmd==0x415f for cmd,*_ in native[1])==sum(5*(2 if c>=4 else 1) for c in (left,right) if c)
            print('PASS 415F shared receiver',left,right,'stack fill',hex(poison),'all settings and events equal; initialized member values checked.')
            results.append((left,right,poison,native,prepared))
    return results
