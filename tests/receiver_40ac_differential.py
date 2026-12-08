"""Vary the actual 40AC record in a shared received batch. Six omitted handlers
and parameter semaphore stubs remain explicit. Compare exact state/events and
independently check the 40AC stores, rather than relying on equality alone.
"""
import hashlib
import struct
from audit_batch_pre_callbacks import inventory
from audit_archived_40ac_parameters import BLOB_PATH,BLOB_SHA,decode
from audit_still_inline_identity import tag
from receiver_prepared_batch import check
from factory_still_batch_receive import SETTINGS
from factory_still_job_buffers import VA_BASE


def run(peer,clean,epoch,identity):
 raw,rows=inventory();record,=[r for r,_,_ in rows if r.command==0x40ac]
 ids=struct.unpack_from('<40I',raw,0x13bff00-VA_BASE)
 blob=BLOB_PATH.read_bytes();assert hashlib.sha256(blob).hexdigest()==BLOB_SHA
 observations={}
 for override in range(4):
  body=bytearray(clean);body[record.packet_offset+8]=override;body=bytes(body)
  wire=tag(body,epoch,identity)
  native=check(peer,body,body,direct=True)
  prepared=check(peer,wire,body)
  assert native==prepared,(override,'direct/prepared mismatch')
  # This selected batch's preceding handlers supply index=0, auxiliary=0,
  # mode=0 and disabled candidate records. Check those upstream stores rather
  # than silently seeding them just before 40AC.
  prior=bytearray(0xef4)
  for command,addr,n,value in prepared[1]:
   if command==0x40ac:break
   prior[addr-SETTINGS:addr-SETTINGS+n]=int(value).to_bytes(n,'little')
  for offset in (0xe4,0x2c4,0x148,0x104,0x114):assert struct.unpack_from('<I',prior,offset)==(0,)
  ident=ids[2+int(override in (1,2))]
  first,second=struct.unpack('<HH',decode(blob,ident)[:4])
  assert prepared[10]==(ident,ident)
  chosen=struct.unpack_from('<I',prior,0x110)[0];category=prior[0x10e]
  expected=[(0xcd0,4,override),(0xdc,2,first),(0xde,2,second),
            (0xe8,4,chosen),(0xec,4,category),(0xe0,2,first),(0xe2,2,second),(0xf8,4,3)]
  actual=[(addr-SETTINGS,n,value) for command,addr,n,value in prepared[1] if command==0x40ac]
  assert actual==expected,(override,actual,expected)
  observations[override]=(ident,first,second)
 assert observations[0]==observations[3] and observations[1]==observations[2]
 assert observations[0]!=observations[1]
 print('PASS 4 actual 40AC payload variants: original predecessor state verified, two distinct archived ID/value selections, eight exact native stores per case; whole direct/prepared observations equal. Six skipped handlers and parameter locks remain unverified.')

if __name__=='__main__':
 raise SystemExit('Run through audit_matched_photo_pair.py with a matched CP directory')
