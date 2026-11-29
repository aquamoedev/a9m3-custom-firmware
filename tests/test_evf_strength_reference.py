"""Discriminate two possible 4.00 fixed live Gamma references using native output.

Both links are emulator-only hypotheses; the other blocks use synthetic data.
The factory chooses its actual row from a supplied producer context. Neither
the test's context nor the reference built into a trial proves a menu setting.
"""
import json
from pathlib import Path
import struct
import tempfile

from test_calibrated_strength import expected_gamma, initializer, synthetic_data
from factory_evf_rebuild import FactoryEvfRebuild
from test_evf_selected_gamma import Scenario, ap, cp, native, produced_params


def exercise(tmp):
    original=json.loads((native.ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes())
    curve=original['parameters']['live']['gamma']['records'][0]
    ap_build=ap.parse_ap_elf(ap.build_ap_m3_elf(tmp))
    factory=FactoryEvfRebuild()
    # Raw Setting Effect ON=0; the producer converts it to cfg+6 == 1.
    params={r:produced_params(factory.stock,m,0) for r,m in ((0,1),(10,0))}
    stock={}
    for r in params:
        w,meta=factory.rebuild(active_bank=0,params_snapshot=params[r])
        assert w.direct_y==w.y and (meta.main_row,meta.column,meta.reference_row)==(r,6,r)
        stock[r]=(list(w.y),list(w.divisions),list(struct.unpack_from('<II',w.raw,4+0x46c)))
    assert stock[0]!=stock[10]
    traces={}
    for fixed,(ys,div,bounds) in stock.items():
        data=synthetic_data(original)
        data.update(live_gamma_y=ys,live_divisions=div)
        data['gamma_input_bounds'][7]=bounds
        src=tmp/f'trial_{fixed}.c'
        src.write_text('#include "cp_engine.h"\nstatic const a9clut_st_baseline b={'+
                       ','.join('.'+k+'='+initializer(v) for k,v in data.items())+
                       '};\nconst a9clut_st_baseline *const a9clut_cp_fixed_st=&b;\n',encoding='ascii')
        s=Scenario(cp.inspect_elf(cp.build_cp_elf(tmp,st_source=src)),ap_build)
        output={}
        for strength in range(10,101,10):
            edit=s.ap.scratch+0x2100
            s.ap.mu.mem_write(edit,struct.pack('<8hHH',*([0]*8),strength,0))
            assert s.ap.request(ap.REQ_PREVIEW,0,0,edit)==0
            mixed=expected_gamma(curve,ys,div,strength)
            want=bytearray(curve)+bytearray(struct.pack('<I',2))
            struct.pack_into('<129I',want,0,*mixed)
            struct.pack_into('<I',want,0x220,mixed[-1])
            # Only the comparison oracle changes here; the CP look comes
            # from the imported JSON via normal activation and bank lookup.
            s.records[0]=bytes(want)
            for row in (0,10):
                s.refresh(0,2,params_snapshot=params[row],row=row)
                read=s.consumer.consume(*s.vm.banks(),s.active())
                assert read is not None and read.output.y==tuple(mixed)
                assert read.output.divisions==tuple(want[516:528])
                output[strength,row]=read.output.y
            assert output[strength,0]==output[strength,10]
        traces[fixed]=output
    for strength in range(10,101,10):
        a,b=(traces[r][strength,0] for r in (0,10))
        different=sum(x!=y for x,y in zip(a,b,strict=True))
        assert different==(128 if strength<100 else 0)
        print(f'{strength:3}%: {different}/129 samples differ; endpoints {a[-1]}, {b[-1]}')


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as td:
        exercise(Path(td))
