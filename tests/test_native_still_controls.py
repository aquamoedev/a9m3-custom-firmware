"""AP-only native still controls: exercise the actual menu, durable data and factory scalar formatter."""
import argparse
import json
import struct
import tempfile
from pathlib import Path
import test_a9clut_ap_unicorn as ap
import test_photo_look_apply as replay

UP,DOWN,LEFT,RIGHT,OK,MENU = (0x2010000,0x2010003,0x2010006,0x2010009,0x201000c,0x201000f)
DEFAULTS = (2,-3,4,1,-2,5,3,2)
class Local(ap.SelectorHarness):
    cap_event=0x02070000  # EVENT_INPUT_TACT_CAP_ON; not identified as the physical half-press.
    def __init__(self,*args):
        super().__init__(*args)
        self.ctrl=self.scratch+0x26000
        self.mu.mem_write(self.ctrl+0x170,struct.pack('<Q',self.ctrl+0x400))
        self.mu.mem_write(self.ctrl+0x400,struct.pack('<Q',self.ctrl+0x500))
        self.mu.mem_write(self.ctrl+0x500,struct.pack('<Q',self.ret_sentinel))
        self.cap_forward=[]; self.text_refs=[];self.detail_paints=0
        for nm in ('clut_orig_c7_dispatch','clut_orig_c7_pres_update'):
            a=self.bias+self.syms[nm]
            if not any(lo<=a<=hi for lo,hi,_ in self.mu.mem_regions()):self.mu.mem_map(a&~4095,4096)
            self.mu.mem_write(a,bytes.fromhex('c0035fd6'))
            self.stubs[a]=nm
            self.mu.hook_add(ap.uc.UC_HOOK_CODE,self._on_code,begin=a,end=a)
    def key(self,event,message=0):
        return self.call('a9clut_hook_c6_dispatch',self.ctrl,message,event)
    def cap(self,detail=False):
        msg=self.scratch+0x1b000
        raw=struct.pack('<4I',7,0x87,self.cap_event,0x65)
        self.mu.mem_write(msg,raw)
        which='c7' if detail else 'c6'
        count=len(self.cap_forward)
        assert self.call('a9clut_hook_'+which+'_dispatch',0,msg,self.cap_event)==73
        assert self.cap_forward[count:]==[('clut_orig_'+which+'_dispatch',msg,raw)]
    def _on_code(self, mu, addr, size, data):
        name=self.stubs.get(addr)
        if name=='clut_native_dialog_widget':
            ref,=struct.unpack('<Q',mu.mem_read(mu.reg_read(ap.A64.UC_ARM64_REG_X0),8))
            self.text_refs.append(ref)
        if name=='clut_orig_c7_pres_update':
            assert mu.reg_read(ap.A64.UC_ARM64_REG_X0)==self.presenter
            self.detail_paints+=1
            return
        if name in ('clut_orig_c6_dispatch','clut_orig_c7_dispatch') and mu.reg_read(ap.A64.UC_ARM64_REG_X2)==self.cap_event:
            msg=mu.reg_read(ap.A64.UC_ARM64_REG_X1)
            self.cap_forward.append((name,msg,bytes(mu.mem_read(msg,16))))
            mu.reg_write(ap.A64.UC_ARM64_REG_X0,73)
            return
        if name=='exec_infra_cmd': raise AssertionError('private CP transport in AP-only image')
        super()._on_code(mu,addr,size,data)
    def _on_svc(self, mu, num, data):
        r=mu.reg_read
        if (getattr(self,'index_fault',False) and r(ap.A64.UC_ARM64_REG_X8)==56 and
            r(ap.A64.UC_ARM64_REG_X2)&3 and self._read_cstr(r(ap.A64.UC_ARM64_REG_X1)).endswith(('IDX0.BIN','IDX1.BIN'))):
            mu.reg_write(ap.A64.UC_ARM64_REG_X0,(-5) & 0xffffffffffffffff)
            return
        super()._on_svc(mu,num,data)
    def values(self):
        p=self.scratch+0x6000
        if not self.call('a9clut_saved_still_values',p): return None
        return struct.unpack('<8h', self.mu.mem_read(p,16))
    def finish(self):
        self.callback(self.registered_jobs[-1][1],2)
        self.paint()
    def detail(self,key):
        assert self.call('a9clut_hook_c7_dispatch',0,0,key)==1

def run(elf,bias):
    doc=ap.m1.make_valid_look(name='Local controls',with_grid=True)
    other=ap.m1.make_valid_look(name='Replacement',uid='33345678-1234-4234-8234-123456789abc')
    files={name:ap.m1.look_v2.encode(x) for name,x in [('a.json',doc),('b.json',other)]}
    def boot(fs=None):
        h=Local(*elf,bias,files)
        h.internal_fs.update(fs or {})
        return h
    h=boot()
    assert h.values() is None and not h.file_calls
    assert h.request(ap.REQ_SCAN)==h.request(ap.REQ_IMPORT,0)==0
    assert h.call('a9clut_ui_open_selector')==0 and h.word(124)==0
    old_files=dict(h.internal_fs)
    n=len(h.registered_jobs)
    assert h.key(DOWN)==1 and h.word(12)==0
    assert h.call('a9clut_hook_c6_dispatch',0,0,RIGHT)==1 and h.word(0)==1
    h.mu.mem_write(h.ctrl+0x180,struct.pack('<I',1))
    assert h.key(RIGHT)==1 and h.word(0)==1
    h.mu.mem_write(h.ctrl+0x180,bytes(4))
    h.key(0x0201000b);assert h.word(0)==1  # forwarded repeat is not a new scene
    h.key(0x0201004e);assert h.word(0)==1
    assert h.key(RIGHT)==1 and h.word(0)==2
    h.cap(detail=True)
    # All six numerical controller positions, including the historical slot 5
    # alias, must be safe while no presenter pool memory is mapped.
    for i in range(6):
        ctrl=bias+0x7358dc8+i*0x5000
        assert h.call('a9clut_hook_c7_dispatch',ctrl,0,UP)==1
        assert h.call('a9clut_hook_c7_dispatch',ctrl,0,DOWN)==1
    assert h.detail_paints==0
    widget=h.scratch+0xb000
    for initial,expected in ((0,1),(4,4)):
        h.mu.mem_write(widget+0x33c,struct.pack('<I',initial))
        h.text_refs.clear();h.call('a9clut_hook_c7_pres_update',h.presenter)
        assert h.text_refs==[h.presenter+0x100+0x108] # +0xf0 option name left to the factory
        assert h.labels[-1]=='Contrast: +2' and h.mu.mem_read(widget+0x33c,4)==struct.pack('<I',expected)
        assert h.mu.mem_read(widget+0x30,4)==struct.pack('<I',0x0200ab50)
    h.detail(RIGHT)  # first scalar +1
    h.detail(UP)
    for _ in range(5): h.detail(LEFT)  # 100 -> 50%, while the editor still shows its full target
    h.call('a9clut_hook_c7_pres_update',h.presenter)
    assert h.labels[-1]=='Adjustment strength: 50%'
    h.detail(DOWN);h.call('a9clut_hook_c7_pres_update',h.presenter)
    assert h.labels[-1]=='Contrast: +3'
    assert len(h.registered_jobs)==n and h.internal_fs==old_files and h.values() is None
    h.detail(OK)
    assert h.word(0)==1 and h.word(124)==3
    assert h.call('a9clut_ui_open_selector')==0 and h.word(124)==3
    h.cap()
    calls=len(h.registered_jobs)
    h.key(0x030abcde)  # opaque non-editor event, not a guessed half-press number
    assert h.forwarded[-1]==0x030abcde and len(h.registered_jobs)==calls and h.word(124)==3
    h.paint();assert h.labels[-1]=='Saving...'
    h.finish(); assert h.word(124)==4 and h.labels[-1]=='Saved. MENU: back'
    effective=(2,-2,2,1,-1,5,3,2)
    assert h.values()==effective and h.key(MENU)==1 and h.word(0)==0
    actual=replay.exercise_still_entry(h,effective)
    saved=dict(h.internal_fs)
    # The saved slot is recovered only on explicit library access, never in mode entry.
    cold=boot(saved)
    assert cold.values() is None and not cold.file_calls and not cold.registered_jobs
    assert cold.call('a9clut_ui_open_selector')==0 and not cold.file_calls
    cold.cap()
    cold.finish()
    assert cold.word(12)==0 and cold.values()==effective
    assert struct.unpack('<8hHH',cold.mu.mem_read(cold.ui+20,20))==(1,0,0,0,0,0,0,0,50,0)
    cold.assert_read_only(saved)
    n=len(cold.registered_jobs);cold.key(UP);cold.key(MENU)
    assert cold.internal_fs==saved and cold.values()==effective and len(cold.registered_jobs)==n
    # Editing A must not overwrite B if an import replaces this occupied slot.
    cold.call('a9clut_ui_open_selector')
    cold.key(RIGHT);cold.detail(RIGHT)
    assert cold.request(ap.REQ_SCAN)==cold.request(ap.REQ_IMPORT,0,1)==0
    changed=dict(cold.internal_fs)
    cold.detail(OK);cold.finish()
    assert cold.labels[-1]=='Save unconfirmed. Reopen.' and cold.internal_fs==changed
    # A rejected durable write cannot display "Saved" or change the recovered selection.
    fault=boot(saved);fault.call('a9clut_ui_open_selector');fault.finish()
    fault.key(UP);fault.index_fault=True;fault.key(OK);fault.finish()
    assert fault.labels[-1]=='Save unconfirmed. Reopen.' and fault.internal_fs==saved
    assert fault.key(MENU)==1
    fresh=boot(fault.internal_fs);fresh.call('a9clut_ui_open_selector');fresh.finish()
    assert fresh.values()==effective
    # Switch Off via the actual list. Until its index transaction completes A remains selected.
    h.call('a9clut_ui_open_selector');h.key(UP);assert h.word(12)==16
    h.key(OK);assert h.values()==effective
    h.finish();assert h.word(124)==4 and h.values() is None
    actual(checks='none')
    assert not cold.rpc_log and not h.rpc_log
    print(f'[PASS] {bias:#x}: menu at 50%, unsmoothed editor, factory formatter, cold restore, cancel, stale slot and Off')

def original_json(elf,path):
    raw=path.read_bytes()
    defaults=json.loads(raw)['defaults']
    values=tuple(defaults[k] for k in ('contrast','highlights','shadows','fade','saturation','sharpness','sharpness_range','clarity'))
    h=Local(*elf,0x10000000,{'source.json':raw})
    assert h.request(ap.REQ_SCAN)==h.request(ap.REQ_IMPORT,0)==0
    h.call('a9clut_ui_open_selector');h.key(DOWN);h.key(OK);h.finish()
    assert h.word(124)==4 and h.values()==values
    assert h.internal_fs['/setting/clut/looks/L00.JSON']==raw
    # Match the formatter, not just the RAM values, at each saved strength.
    # ACROS's authored values are exactly ST; add edits in both directions
    # and beyond native limits to distinguish edit order and signed ties.
    expected=list(values)
    format_still=replay.exercise_still_entry(h,expected)
    limits=((-9,9),(-9,9),(-9,9),(0,9),(-9,9),(0,9),(1,5),(0,9))
    reset=(0,0,0,0,0,4,3,1)
    delta=(8,-7,6,7,-5,9,-8,8)
    target=[min(hi,max(lo,v+d)) for v,d,(lo,hi) in zip(values,delta,limits,strict=True)]
    for s in range(100,9,-10):
        assert h.key(MENU)==1 and h.call('a9clut_ui_open_selector')==0
        assert h.key(RIGHT)==1 and h.word(0)==2
        if s==100:
            for d in delta:
                for _ in range(abs(d)): h.detail(RIGHT if d>0 else LEFT)
                h.detail(DOWN)
        else:
            h.detail(UP);h.detail(LEFT)
        h.detail(OK);h.finish()
        assert h.word(124)==4
        expected[:]=[]
        for a,b in zip(reset,target,strict=True):
            n=a*(100-s)+b*s
            q,r=divmod(abs(n),100)
            expected.append((q+(r>=50))*(1 if n>=0 else -1))
        assert h.values()==tuple(expected)
        format_still()
    assert h.internal_fs['/setting/clut/looks/L00.JSON']==raw and not h.rpc_log
    print(f'[PASS] Original {path.name}: factory records match eight authored defaults at 100%, and fixed-ST blending with edits at all ten strengths',values)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--look',type=Path)
    parser.add_argument('--elf', type=Path, help='replay the exact linked AP from the partition build')
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        elf=ap.parse_ap_elf(args.elf or ap.build_ap_m3_elf(Path(d),native_scalars=True))
        for bias in (0x10000000,0x40000000):run(elf,bias)
        if args.look:original_json(elf,args.look)
