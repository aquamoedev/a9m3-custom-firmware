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
    def _on_code(self, mu, addr, size, data):
        if self.stubs.get(addr)=='exec_infra_cmd': raise AssertionError('private CP transport in AP-only image')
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
    assert h.key(RIGHT)==1 and h.word(0)==2
    h.detail(RIGHT)  # first scalar +1
    h.detail(UP);h.detail(LEFT)  # stored-only LUT strength 100 -> 90
    assert len(h.registered_jobs)==n and h.internal_fs==old_files and h.values() is None
    h.detail(OK)
    assert h.word(0)==1 and h.word(124)==3
    assert h.call('a9clut_ui_open_selector')==0 and h.word(124)==3
    calls=len(h.registered_jobs)
    h.key(0x030abcde)  # opaque non-editor event, not a guessed half-press number
    assert h.forwarded[-1]==0x030abcde and len(h.registered_jobs)==calls and h.word(124)==3
    h.paint();assert h.labels[-1]=='Saving...'
    h.finish(); assert h.word(124)==4 and h.labels[-1]=='Saved. MENU: back'
    effective=(3,*DEFAULTS[1:])
    assert h.values()==effective and h.key(MENU)==1 and h.word(0)==0
    actual=replay.exercise_still_entry(h,effective)
    saved=dict(h.internal_fs)
    # The saved slot is recovered only on explicit library access, never in mode entry.
    cold=boot(saved)
    assert cold.values() is None and not cold.file_calls and not cold.registered_jobs
    assert cold.call('a9clut_ui_open_selector')==0 and not cold.file_calls
    cold.finish()
    assert cold.word(12)==0 and cold.values()==effective
    assert struct.unpack('<8hHH',cold.mu.mem_read(cold.ui+20,20))==(1,0,0,0,0,0,0,0,90,0)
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
    print(f'[PASS] {bias:#x}: real menu -> eight native controls; strength stored only; factory formatter, cold restore, cancel, stale slot and Off')

def original_json(elf,path):
    raw=path.read_bytes()
    defaults=json.loads(raw)['defaults']
    values=tuple(defaults[k] for k in ('contrast','highlights','shadows','fade','saturation','sharpness','sharpness_range','clarity'))
    h=Local(*elf,0x10000000,{'source.json':raw})
    assert h.request(ap.REQ_SCAN)==h.request(ap.REQ_IMPORT,0)==0
    h.call('a9clut_ui_open_selector');h.key(DOWN);h.key(OK);h.finish()
    assert h.word(124)==4 and h.values()==values
    assert h.internal_fs['/setting/clut/looks/L00.JSON']==raw
    replay.exercise_still_entry(h,values)
    print(f'[PASS] Original {path.name}: eight authored defaults in the factory still-mode records',values)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--look',type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        elf=ap.parse_ap_elf(ap.build_ap_m3_elf(Path(d),native_scalars=True))
        for bias in (0x10000000,0x40000000):run(elf,bias)
        if args.look:original_json(elf,args.look)
