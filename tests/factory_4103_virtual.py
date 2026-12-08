"""IDA-verified 4103 virtual dispatch and bounded constructor prefix."""
from audit_batch_handler_borrows import OBJ,TABLE,FLAG,VIRTUAL,INIT,bind_factory_object
DIGESTS=(
 (0x844fd4,0x844fe8,'ce12d86f996818fc6d97842bf80be08c573924af85aaa182934723ae85454b40'),
 (0x8916ce,0x8916d8,'bda506e7fc8273a1398b0eab788adad98846dd99fb678ad31415bca3b805da88'),
 (0x891d18,0x891d26,'9aa3f9722b42f66537f4dc957f5e40951f83254f0d89126a4db6861bd81fee90'),
 (0x88684e,0x88685c,'35a9b9cfde7e83de0e7b46c3c0d36ce490e1b5277086d8b5d6507f59633901a4'),
 (0x8916d8,0x8916f0,'d91a136e263a97508a02f7469d5b9c36469529bd82064e131c4b9ea5ee7ea504'))


def compare_cases(p,clean,epoch,identity):
    import struct
    from audit_batch_pre_callbacks import inventory
    from audit_still_inline_identity import tag
    from receiver_prepared_batch import check
    _,rows=inventory();record,=[r for r,_,_ in rows if r.command==0x4103]
    for flag,value,want in ((0,4,4),(1,4,7),(1,3,3),(255,4,7)):
        packet=bytearray(clean);packet[record.packet_offset+8]=value;packet=bytes(packet)
        wire=tag(packet,epoch,identity)
        native=check(p,packet,packet,direct=True,virtual_flag=flag)
        prepared=check(p,wire,packet,virtual_flag=flag)
        assert native==prepared
        assert struct.unpack_from('<I',prepared[0],0xd84)==(want,)
    print('PASS 4103 shared receiver: original constructor-prefix/virtual getter, 4->7 only with nonzero flag; direct and restored settings/events equal in four controls. Object lifetime remains fixture-owned.')
