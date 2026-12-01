"""Full original 40AC handler/recompute with archived BK4, selected valid inputs.
Parameter semaphore is stubbed by the shared harness. All other code executes;
no camera mode validity or pixel claim, no modification of the archive.
"""
import struct
from itertools import product
from audit_archived_40ac_parameters import check as archived,WORK,STACK
from factory_still_batch_receive import SETTINGS

SPANS=((0x38986c,0x38989c,'54cdc1bbcd8ce373b2d761fee50a73c713eca9b36440f9dc75c5441da5832bf2'),
 (0x384dfc,0x384f7c,'e1c81a9a51bc4138822221c88eb14c27d0a5621f6b4a466a17c5ad396fcd9f9d'))

def probe(vm,call,mapping,ids,values,events,providers):
 mapping(SETTINGS,SETTINGS+0xef4);mapping(0x1b03000,0x1b04000)
 count=0
 # Both candidate records can be disabled or active. Category values stay <4;
 # diagnostic/assert-only branches are deliberately not assigned fake returns.
 for index,mode,aux,left,right in product(range(4),(0,31,32),(0,1),(0,1,2),(0,1,2)):
  for override in ((0,1,2,3) if aux==0 else (0,)):
   packet=bytes(8)+bytes([override,0,0,0]);vm.mem_write(WORK,packet)
   initial=bytearray(0xef4)
   def w(off,val):struct.pack_into('<I',initial,off,val)
   w(0xe4,index);w(0x148,mode);w(0x2c4,aux);w(0x104,left);w(0x114,right)
   initial[0x10e]=1;initial[0x11e]=2;initial[0x10f]=0;initial[0x11f]=1
   w(0x110,0x11112222);w(0x120,0x33334444)
   expected=bytearray(initial);struct.pack_into('<I',expected,0xcd0,override)
   wanted=[]
   def pair(dest,category,auxiliary):
    ident=ids[2*((1,4,3,0)[index]+5*category)+int(auxiliary==1 or override in (1,2))]
    wanted.append(ident);expected[dest:dest+4]=values[ident][:4]
   pair(0xdc,0,aux)
   if left:pair(0x110,1,aux)
   if right:pair(0x120,2,aux)
   left_score=3 if left else 0;right_score=2 if right else 0
   chosen=0x110 if left_score>=right_score else 0x120
   expected[0xe8:0xec]=expected[chosen:chosen+4]
   struct.pack_into('<I',expected,0xec,1 if chosen==0x110 else 2)
   category=(0 if aux else 1) if mode==31 else (1 if aux else 2) if mode==32 else 0
   pair(0xe0,category,aux)
   # Ranking [1,3,2,0] makes active type2/right candidate win the selected
   # final value here; otherwise the inactive rank is zero.
   final=1 if right==2 else 0 if left==2 else 3
   struct.pack_into('<I',expected,0xf8,final)
   vm.mem_write(SETTINGS,bytes(initial));vm.mem_write(STACK-4096,b'\xa5'*4096)
   events.clear();providers.clear()
   assert call(0x38986c,WORK)==1
   got=bytes(vm.mem_read(SETTINGS,0xef4))
   assert got==expected,(index,mode,aux,left,right,override,[(hex(i),a,b) for i,(a,b) in enumerate(zip(got,expected)) if a!=b][:12])
   assert providers==wanted and events==['lock','unlock']*len(wanted)
   assert bytes(vm.mem_read(WORK,len(packet)))==packet;count+=1
 print(f'PASS {count} full native 40AC cases: archived reads, conditional candidate recompute, precedence and mode-specific result; entire settings area matches independent oracle. Parameter lock remains stubbed; runtime store and pixels unknown.')

if __name__=='__main__':archived(extra_spans=SPANS,probe=probe)
