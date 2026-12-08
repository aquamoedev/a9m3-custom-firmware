"""Pinned inventory of twelve archived regional BK4 blobs, scoped to 40AC IDs.
Whole-file differences are preserved; equality of 320 selected bytes is not
whole-blob equality, runtime selection, or camera output equivalence.
"""
import hashlib
import struct
from audit_archived_40ac_parameters import BLOB_PATH,decode,check
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE

BLOBS={
 'CX89600_ALLLANG.bin':'e4066d7f82160d1368d3b6436eff165ddedc1c71ef39c0a76d20435710299622',
 'CX89600_E38.bin':'4bb61928db5ff071ff98632ff2b69dfc3711b07f794fc71342ab00c0df6173e8',
 'CX89600_J1.bin':'bb6bcdadd1fb2956f63c9b19a9c0cd5d1e788f1cb960e0d7746a7e032c1fceb8',
 'CX89600_KR2.bin':'d860f1e12d06e6e917f5ddb838107ac615f7d59e82c322cf6fa934d54b772e27',
 'CX89600_UC2.bin':'f8e921bc87d156c3ece49ea9ab33f55ea630ab152e25c84fb52f9dd27ba9e2e1',
 'CX89601_AF1.bin':'4d0e9da02e6d71cec28373fef904e0aae14a19a9a622a725a66da87ba4d6c617',
 'CX89601_ALLLANG.bin':'753804f16d9c3e83e26e5f5b5b09ca0d131002e9985c6d14b2dc5f1153ba6f1d',
 'CX89601_AP2.bin':'40c3340f192a872da6c48576b6759c4d914f4a7994013c606301bec65a79e300',
 'CX89601_CEC.bin':'7b82ee21020566fc13eb1f567e4d7d7c2206c08f04deb201a39d77faa64aee64',
 'CX89601_CN2.bin':'3f34a20e950b5b13bf4de82861437bb7651490b279db90e07bfded127e5ce562',
 'CX89601_IN5.bin':'7fd6e0014a16cc5d99d7f0b0d62451a7c29f7b3378763850b294df2c8431e7f1',
 'CX89601_JE3.bin':'904dc90d2e7c6c7901650f513a9c199ba6e732fca05423762bf43a417e23a425'}
VALUES_SHA='9d7367cee70d853943bf59db38a8defe141ca9c75ee91a7fd9cb3766e146ee3f'

def run():
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 ids=struct.unpack_from('<40I',raw,0x13bff00-VA_BASE);baseline=None
 assert len(set(BLOBS.values()))==12
 for name,digest in BLOBS.items():
  path=BLOB_PATH.parent/name;blob=path.read_bytes()
  assert len(blob)==2554856 and hashlib.sha256(blob).hexdigest()==digest
  assert blob[12:15]==b'BK4' and struct.unpack_from('<I',blob,16)==(833,)
  values=tuple(decode(blob,ident) for ident in ids)
  assert all(len(v)==8 for v in values)
  assert hashlib.sha256(b''.join(values)).hexdigest()==VALUES_SHA
  if baseline is None:baseline=values
  assert values==baseline
  check(path,digest)
 print('PASS 12 distinct archived blobs: all 480 selected records are length8 and identical by ordered ID; 960 native helper selections passed. Only selected values are equal, not whole files, runtime store, or pixels.')

if __name__=='__main__':run()
