"""Unified installed consumers against the exact built AP/CP pair.
No research ELF injection. Native context/calibration and OSAL are offline
fixtures; outputs do not establish camera boot, ISP latch or JPEG pixels.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from unicorn import arm_const as A
from test_evf_selected_gamma import component_modules,APWithCP,ap,cp
from factory_live_origin_receive import LiveOriginReceiver,BATCH_DISPATCH,BATCH_SENDER
from factory_still_color_base import TEMPLATE,CN2_SHA256,CC1_BANK,MATRIX_BANK
from still_send_scope import OrdinarySend
from elftools.elf.elffile import ELFFile

BASE=0x108000

def run(folder):
 c,a=component_modules(folder);image=(folder/'cp/cpapp-b.bin').read_bytes()
 files={n+'.json':(ap.ROOT/'build/a7m4-public-looks'/('filters_fuji_'+n+'.json')).read_bytes() for n in ('acros','velvia')}
 docs=[json.loads(b) for b in files.values()]
 import copy
 no_grid=copy.deepcopy(docs[0]);no_grid['id']='142c3652-a149-4c10-b243-14a932758960';no_grid['name']='ACROS no-grid control'
 no_grid['required_capabilities']=[x for x in no_grid['required_capabilities'] if x!='native-grid405-separate-v1']
 no_grid['parameters']['grid']={'mode':'disabled'};no_grid['payload_sha256']=ap.m1.look_v2.runtime_hash(no_grid)
 files['zz-no-grid.json']=json.dumps(no_grid,separators=(',',':')).encode();docs.append(no_grid)
 peer=cp.CpUnicornHarness(*c);host=APWithCP(*a,0x10000000,files);host.peer=peer
 mu=peer.mu
 def mapping(lo,n):
  for page in range(lo&~4095,(lo+n+4095)&~4095,4096):
   if not any(x<=page<=y for x,y,_ in mu.mem_regions()):mu.mem_map(page,4096)
 def load(lo,hi):
  mapping(lo,hi-lo);mu.mem_write(lo,image[lo-BASE:hi-BASE]);mu.ctl_remove_cache(lo,hi)
 def word(p,v):mu.mem_write(p,struct.pack('<I',v))
 peer.call(peer.syms['a9clut_cp_boot_init'])
 assert host.request(ap.REQ_SCAN)==0
 for i in range(3):
  rc=host.request(ap.REQ_IMPORT,i,i);assert rc==0,(i,rc)
 rx=LiveOriginReceiver(peer,image)
 load(0x95a290,0x95a294)
 for lo,hi in ((0x7ab662,0x7ab788),(0x7ab8b4,0x7aba1a)):
  load(lo,hi)
  for addr in list(peer.stubs):
   if lo<=addr<hi:del peer.stubs[addr]
 template=TEMPLATE.read_bytes();assert hashlib.sha256(template).hexdigest()==CN2_SHA256
 for va,off,n in ((0x182f150,0x1ccb90,0x1200),(CC1_BANK,0x1cdd94,0x2000),(0x1b4f07e,0x1cfd98,0x300),(0x1832350,0x1d1cb4,0x400),(MATRIX_BANK,0x1d24c4,0x7000)):
  mapping(va,n);mu.mem_write(va,template[off:off+n])
 # Neutral native adjustment fixture; read the actual helper result per call.
 mu.mem_write(0x182f150,bytes(0x632));mu.mem_write(0x1b4f07e+0x30,bytes(8))
 ctx,hdr,inner,out,delta=(peer.SCRATCH+x for x in (0x4000,0x4400,0x4800,0x4c00,0x4d00))
 mu.mem_write(ctx,struct.pack('<3I',hdr,inner,inner+0x300));mu.mem_write(inner,bytes(0x700))
 mu.mem_write(inner+0x1a0,struct.pack('<3H',1024,1536,2048));diag=(1024,1536,2048)
 with (folder/'lib/appFw.so').open('rb') as f:
  ef=ELFFile(f)
  def instruction(va):
   off,=ef.address_offsets(va,4);f.seek(off);return f.read(4)
  send,entry=instruction(0x33276d8),instruction(0x31c9590)
 sender=OrdinarySend(host,send,entry)
 from unified_grid_replay import Grid
 grid=Grid(peer,image,mapping)
 from unified_gamma_replay import Gamma
 gamma=Gamma(peer,image,mapping)
 from unified_live_gamma_replay import LiveGamma
 live_gamma=LiveGamma(peer,image,mapping)
 def receive_batch(packet):
  p=rx.addr;mu.mem_write(p,bytes(packet))
  word(BATCH_SENDER,0x80020003) # suppress unrelated sender callback
  mu.reg_write(A.UC_ARM_REG_SP,peer.STACK_TOP-0x400)
  mu.reg_write(A.UC_ARM_REG_R0,0x402f);mu.reg_write(A.UC_ARM_REG_R1,p+0x1c0)
  mu.emu_start(0x95a291,0x95a294,count=6000)
  assert mu.reg_read(A.UC_ARM_REG_PC)==0x95a294
  return rx.direct()
 def native_cc1(color):
  peer.call(peer.syms['a9clut_stock_cc1'],out,color,ctx)
  return struct.unpack('<24h',mu.mem_read(out,48))
 def native_matrix(group,color):
  peer.call(peer.syms['a9clut_stock_matrix'],out,group,ctx,color)
  return struct.unpack('<27h',mu.mem_read(out,54))
 def blend(x,y,s):
  v=x*(100-s)+y*s
  return (v+50)//100 if v>=0 else -((-v+50)//100)
 counts={'cc1':0,'matrix':0,'batch':0}
 for look,strength,color in [(None,100,0),*( (i,s,0) for i in range(2) for s in (10,50,100)),(1,50,20),(None,100,0),(2,50,0),(None,100,0)]:
  edit=host.scratch+0x2100;host.mu.mem_write(edit,struct.pack('<8hHH',*([0]*8),strength,0))
  assert (host.request(ap.REQ_OFF) if look is None else host.request(ap.REQ_PREVIEW,look,settings=edit))==0
  native=(0,0,0,0,0,4,3,1)
  if look is None:effective=native
  else:
   # Independent scalar strength materialization is already tested by the
   # packaged scalar suite; capture expected values from the immutable header.
   names=('contrast','highlights','shadows','fade','saturation','sharpness','sharpness_range','clarity')
   effective=tuple(blend(x,docs[look]['defaults'][name],strength) for x,name in zip(native,names))
  custom=look is not None and color==0
  packet=sender.run(effective,selector=0x12 if color==20 else 0,base=11 if color==20 else 0,native_values=native,apply=custom,receive=False)
  assert receive_batch(packet)==custom;counts['batch']+=1
  if custom:
   plain=bytearray(packet);plain[0x1c9:0x1cc]=bytes(3)
   assert not receive_batch(plain);assert receive_batch(packet)
   stale=bytearray(packet);stale[0x1cb]^=0x40
   assert not receive_batch(stale);assert receive_batch(packet)
  hot_heap=peer.heap_ptr
  live_gamma.run(None if not custom else docs[look]['parameters']['live']['gamma']['records'][0],strength)
  for live in (True,False):
   grid.run(not live,color,None if not custom or docs[look]['parameters']['grid']['mode']=='disabled' else docs[look]['parameters']['grid']['live' if live else 'photo'],strength)
   mu.mem_write(hdr,bytes([0,0 if live else 1])+bytes(254))
   original=native_cc1(color)
   peer.call(peer.syms['a9clut_cp_cc1_delta_helper'],delta,ctx)
   dyn=struct.unpack('<8h',mu.mem_read(delta,16))
   expected=original
   if custom:
    author=sum(docs[look]['parameters']['live' if live else 'photo']['coefficients']['values'],[])
    raw=list(original[:8])+[original[i]-original[i%8] for i in range(8,24)]
    raw[:8]=[raw[i]-dyn[i] for i in range(8)]
    mixed=[blend(x,y,strength) for x,y in zip(raw,author)]
    expected=tuple(mixed[i]+dyn[i] for i in range(8))+tuple(mixed[i%8]+dyn[i%8]+mixed[i] for i in range(8,24))
   peer.call(0x7ab8b4,out,color,ctx)
   assert struct.unpack('<24h',mu.mem_read(out,48))==expected,(look,strength,live,'cc1');counts['cc1']+=1
   for family in (0,35):
    mu.mem_write(MATRIX_BANK+0x196+color,bytes([family]))
    for group in range(16):
     original=native_matrix(group,color);expected=list(original)
     if custom:
      author=docs[look]['parameters']['live' if live else 'photo']['matrices']['values']
      for e in range(3):
       for r in range(3):
        b=e*9+r*3;c1=int(r==0);c2=1+int(r!=2)
        p=blend(-original[b+c1],author[e][group][2*r],strength)
        q=blend(-original[b+c2],author[e][group][2*r+1],strength)
        expected[b+r]=diag[r]+p+q;expected[b+c1]=-p;expected[b+c2]=-q
     peer.call(0x7ab662,out,group,ctx,color)
     assert struct.unpack('<27h',mu.mem_read(out,54))==tuple(expected),(look,strength,live,family,group,'matrix');counts['matrix']+=1
  for row in (0,10):
   for col in range(7):
    record=None if not custom else docs[look]['parameters']['photo']['gamma']['records'][col]
    for direct in (True,False):gamma.run(record,strength,row,col,direct)
    if custom:
     for veto in ('pp','hlg','log','disabled'):gamma.run(record,strength,row,col,True,veto)
  assert peer.heap_ptr==hot_heap,'color consumer allocated from SOLID heap'
  print('PASS unified native consumers',look,strength,color)
 assert gamma.derived_changes>0
 counts.update(photo_gamma=gamma.cases,nonzero_contrast_changed=gamma.derived_changes,live_gamma=live_gamma.count,grid_paths=22)
 print('PASS',counts)

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('components',type=Path);run(p.parse_args().components)
