"""Temporary archived parameter binding for a shared CP VM.
Only group semaphore operations are replaced. Preserve every overwritten byte,
protection and stub; never use the fixture as evidence of live camera loading.
"""
from contextlib import contextmanager
import hashlib
import struct
from audit_archived_40ac_parameters import BLOB_PATH,BLOB_SHA,GROUP_LOCKS,EXTRA,READER_SPANS,HELPER_SPANS,TABLES,ROOT
from audit_full_40ac_handler import SPANS as HANDLER_SPANS
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE

# Caller-selected mapping, not the physical startup address; native binder
# derives all subsequent pointers from this base.
BLOB=0x09000000
HASHED=(*READER_SPANS,*HELPER_SPANS,*EXTRA,*HANDLER_SPANS)
CODE=tuple((lo,hi) for lo,hi,_ in HASHED)+((0x6750c0,0x6757b4),)
LOCK,UNLOCK=0x64b8f8,0x64bc40

@contextmanager
def bound(peer):
 m=peer.mu;ctx=m.context_save();saved=[];added=set();stubs={}
 raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
 blob=BLOB_PATH.read_bytes();assert hashlib.sha256(blob).hexdigest()==BLOB_SHA
 end=BLOB+((len(blob)+4095)&~4095)
 assert all(hi<BLOB or lo>=end for lo,hi,_ in m.mem_regions()),'fixture blob mapping occupied'
 def mapping(lo,hi):
  for page in range(lo&~4095,(hi+4095)&~4095,4096):
   if not any(x<=page<=y for x,y,_ in m.mem_regions()):m.mem_map(page,4096);added.add(page)
 def replace(lo,data):
  mapping(lo,lo+len(data));saved.append((lo,bytes(m.mem_read(lo,len(data)))))
  m.mem_write(lo,data);m.ctl_remove_cache(lo,lo+len(data))
 try:
  for lo,hi,sha in (*HASHED,*TABLES):
   data=raw[lo-VA_BASE:hi-VA_BASE];assert hashlib.sha256(data).hexdigest()==sha;replace(lo,data)
  replace(0x6750c0,raw[0x6750c0-VA_BASE:0x6757b4-VA_BASE])
  for lo,size in ((ROOT,12),(GROUP_LOCKS+20,4)):
   mapping(lo,lo+size);saved.append((lo,bytes(m.mem_read(lo,size))))
  for pc in (LOCK,UNLOCK):mapping(pc,pc+4)
  for pc in list(peer.stubs):
   if pc in (LOCK,UNLOCK) or any(lo<=pc<hi for lo,hi in CODE):stubs[pc]=peer.stubs.pop(pc)
  m.mem_map(BLOB,end-BLOB);added.update(range(BLOB,end,4096));m.mem_write(BLOB,blob);m.mem_protect(BLOB,end-BLOB,1)
  m.mem_write(GROUP_LOCKS+20,struct.pack('<I',0x1234))
  assert peer.call(0x5b4060,BLOB)==0
  assert struct.unpack('<III',m.mem_read(ROOT,12))==(BLOB,BLOB+256,BLOB+256+833*6)
  yield
 finally:
  peer.stubs.update(stubs)
  for lo,data in reversed(saved):m.mem_write(lo,data);m.ctl_remove_cache(lo,lo+len(data))
  m.context_restore(ctx)
  for page in sorted(added):m.mem_unmap(page,4096)
