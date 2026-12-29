"""Generate text-only, stock-bound W13-B ILCE-9M3 4.00 design specifications.

Run from any directory. Requires the sibling unpacked firmware and A7 designs
and the local tmp/open_gate research snapshots. No target access or binary IO
other than reading originals. All coordinates and integer encodings are LE.
"""
import argparse
import ast
import hashlib
import json
import operator
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEV = ROOT.parent / 'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev'
REF = ROOT.parent / 'a7iv-open-gate-test/windows/tools/modding/designs'
EVID = ROOT / 'tmp/open_gate'
OUT = ROOT / 'docs/open-gate/specs'
COMBINED = ROOT / 'output/a9m3-combined/cp/cpapp-b.bin'
CP, DM, AV, MP = 'cpapp-b.bin', 'DmmCfg.bin', 'av-cam.bin', 'libmpr.so'
FILES = {CP:'nflasha8_unpacked/'+CP, DM:'nflasha8_unpacked/'+DM,
         AV:'nflasha3_unpacked/'+AV, MP:'nflasha15_unpacked/lib/'+MP}
NAMES = ['a9m3_400_4k32_col7_spec.json','a9m3_400_4k32_col3_spec.json','a9m3_400_57k32_reference_spec.json']
BASE = 0x108000
AVBASE = 0xffffffc001000000
TILES = {'L':0xdfbde0, 'R':0xdfc998}
ALIGN = (0x698,0xa48,0xae8,0xb88)
ZAF = {i:f for offsets,f in [((0x1de,0x290),'zaf_h'),((0x1e6,0x1ee),'zaf_h-2'),
       ((0x208,0x210,0x218),'(zaf_h-2)//2'),((0x2a0,),'zaf_h+S1_vsum-1'),
       ((0x310,0x320),'zaf_h+ebd'),((0x2b6,0x318),'zaf_h+ebd+pad_y'),
       ((0x314,),'zaf_h+ebd+pad_y-1'),((0x300,),'zaf_h+ebd+raw_h'),
       ((0x30c,0x31c,0x32e),'zaf_h+ebd+raw_h-1')] for i in offsets}
OPS = {ast.Add:operator.add,ast.Sub:operator.sub,ast.Mult:operator.mul,ast.FloorDiv:operator.floordiv}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def formula(expr, env):
    def walk(node):
        if isinstance(node, ast.Name): return env[node.id]
        if isinstance(node, ast.Constant) and type(node.value) is int: return node.value
        if isinstance(node, ast.BinOp): return OPS[type(node.op)](walk(node.left),walk(node.right))
        raise ValueError(expr)
    return walk(ast.parse(expr,mode='eval').body)


def load(p): return json.loads(p.read_bytes())
def evidence(prefix):
    p, = EVID.glob(prefix+'*.json')
    return load(p)
def sha(b): return hashlib.sha256(b).hexdigest()
def le(n,size): return n.to_bytes(size,'little')
def integer(s): return int(s,0) if isinstance(s,str) else s


class Inputs:
    def __init__(self):
        self.stock = {k:(DEV/v).read_bytes() for k,v in FILES.items()}
        self.identity = {k:{'sha256':sha(b),'size':len(b)} for k,b in self.stock.items()}
        require(self.identity == evidence('w4_verified')['files'],'stock identity mismatch')
        self.geom = evidence('w10b'); self.final = evidence('w12d')['a9m3_candidates_summary']
        self.verify = evidence('w5c'); self.pool = evidence('w2b')['dmm']['pools']
        self.si = evidence('w7c')['si_rows']['rows']; self.s = evidence('w7a')['s1_s10_conservation']
        self.banks = evidence('w9_live')['key_physical_regions']; self.loader = evidence('w13a')['verdict']

    def row(self,binary,off,old,new=None,**meta):
        off=integer(off); old=bytes.fromhex(old) if isinstance(old,str) else old
        require(old and self.stock[binary][off:off+len(old)]==old, f'{binary}@{off:#x} stock mismatch')
        row=dict(binary=binary,file_off=hex(off),stock_hex=old.hex(),**meta)
        if binary!=DM: row['va']=hex(off+{CP:BASE,AV:AVBASE,MP:0}[binary])
        if new is not None:
            require(len(new)==len(old),f'{binary}@{off:#x} width');row['target_hex']=new.hex()
        return row


def sensor(inp,b):
    result=[]; mode=('0x5002','0xa301')[b]; col=(7,3)[b]; cp=inp.stock[CP]
    for idx,src in [(18,'0x820'),(19,'0x8c0')]:
        def add(kind,va,old,new=None,**notes):
            result.append(inp.row(CP,va-BASE,old,new,mode=src,kind=kind,**notes))
        add('S0',0x13aec8c+4*idx,le(9,4),le(col,4),segment='3 DRAM')
        for kind,base,stride,sourceidx in [('S1/S5/S6',0x1179ebc,38,(15,6)[b]),('S10',0x117a7ca,38,(15,6)[b])]:
            va=base+idx*stride; donor=base+sourceidx*stride
            old=cp[va-BASE:va-BASE+stride]; new=cp[donor-BASE:donor-BASE+stride]; words=struct.unpack('<19H',new)
            require(sum(words[:8])==(6144 if kind=='S1/S5/S6' else 3072),kind+' horizontal conservation')
            add(kind,va,old,new,donor_va=hex(donor),donor_mode=mode,hsum=sum(words[:8]),vsum=sum(words[8:]),
                field_vas={name:hex(va+2*i) for name,i in ([('width',4),('S5',11),('S1',13),('S6',15)] if kind!='S10' else [('S10',13)])})
        for kind,va,val,target in [('S2',0x1080884+20*idx+6,4,(6,22)[b]),('S7',0x117b0d8+14*idx+8,360,(42,13)[b]),('S8',0x117b0d8+14*idx+12,419,(59,37)[b])]:
            add(kind,va,le(val,2),le(target,2))
        old=struct.pack('<I4H',int(src,16),0,7,649,334)
        add('S4',0x1017dc0+12*(idx-18),old,old[:-2]+le(22,2),base='0x1017d60',stock_h=[0,7,649,334],target_h3=22)
        for i,v in [(4,7),(11,360)]: add('informational f'+str(i),0x1082cc4+32*idx+2*i,le(v,2),donor_value=(6 if i==4 else (416,480)[b]))
        add('drive key',0x10807bc+idx*4,le(int(src,16),4),index=idx)
        add('S7/S8 row context',0x117b0d8+idx*14,'00000101ffff240068011500a301',donor_hex=('00000101ffff20002a0015003b00','00000101ffff04000d0001002500')[b],role='context only; unspecified fields are not target edits')
    donor_idx=(15,6)[b]
    result.append(inp.row(CP,0x10807bc+donor_idx*4-BASE,le(int(mode,16),4),kind='donor key',mode=mode,index=donor_idx))
    result.append(inp.row(CP,0x13aec8c+donor_idx*4-BASE,le(col,4),kind='donor column',mode=mode,index=donor_idx))
    return result


def geometry(inp,b):
    stock=dict(inp.geom['observations']['A9_movie'],**{})
    stock.update(inp.final['stock_0x8c0']); env=stock.copy()
    env.update(inp.final[('col7_0x5002_under_zaf96','col3_0xa301_under_zaf114_persistent_nor')[b]])
    env.update(raw_h=env['pad_y']+env['pad_h'],top_margin=14,bot_margin=14,raw_to_pad_y=env['pad_y'],v_crop=18,S5=12,S6=6,step_v=(6637,6644)[b])
    env['ph_v']=((env['pad_h']-1)*4096-(env['pout_h']-1)*env['step_v'])//2
    tiles={}
    for side,va in TILES.items():
        spec=inp.geom['sides'][side]; src=inp.stock[CP][va-BASE:va-BASE+3000]; dest=bytearray(src); fields=[]; covered=set()
        require(sha(src)==spec['record_sha256']['A9_movie'],'tile identity')
        for key,r in sorted(spec['rows'].items(),key=lambda kv:int(kv[0],16)):
            off=int(key,16); size=4 if off==0x78c else 2
            expr=ZAF.get(off,r['tested_expression']); group='zaf_pix' if off in ZAF else 'geometry'
            if off in ALIGN: expr='((pad_h+15)//16)*8';group='align8'
            old=formula(expr,stock); target=formula(expr,env); encoded=le(target,size)
            require(old==r['observed']['A9_movie'],f'{side}+{off:#x} stock model')
            field=inp.row(CP,va-BASE+off,le(old,size),encoded,offset=hex(off),dtype='u'+str(size*8),stock_val=old,target_val=target,group=group,formula=expr)
            span=set(range(off,off+size));require(not span&covered and max(span)<3000,'overlapping fields');covered|=span
            fields.append(field);dest[off:off+size]=encoded
        require(len(fields)==180 and all(i in covered or src[i]==dest[i] for i in range(3000)),'coverage')
        tiles[side]=dict(va=hex(va),file_off=hex(va-BASE),record_size=3000,stock_sha256=sha(src),lrc_reconstructed_sha256=sha(dest),covered_bytes=len(covered),changed_bytes=sum(x!=y for x,y in zip(src,dest)),fields=fields)
    return dict(stock_geometry=stock,target_geometry={k:v for k,v in env.items() if k!='note'},crop_basis='S4 h3 334 -> 22; preserve 4-row delta to Lrc +0x95e. Candidate, not a sensor measurement.',tiles=tiles)


def buffers(inp,b,ref):
    records=[]; z=(96,114)[b]; size=6144*4104+3072*z
    for p in inp.pool[:3]:
        def add(r,kind,new=None,**extra):
            records.append(inp.row(DM,r['file_offset'],r['stock_hex'],new,kind=kind,key=p['key'],**extra))
        add(p['id_record'],'id_to_key',id=p['id'],unit_bytes=p['unit_bytes'])
        if p['key']!='0x57f':
            r=p['groups'][0]['child_records'][0];add(r,'native_output_capacity');continue
        g=next(g for g in p['groups'] if g['group']=='0xa5');add(g['group_header'],'group_a5');add(g['example_parent_record'],'parent_0x2ac')
        for r in g['child_records']:
            old=bytes.fromhex(r['stock_hex']);add(r,'group_a5_child',None if ref else old[:12]+le(size,4)+old[16:],size_field_offset=r['size_field_offset'])
    require(size*2<=56623104,'A5 over budget')
    dfe=[inp.row(CP,0x327ab2-BASE,bytes.fromhex('6021'),None if ref else bytes([z,0x21]),kind='Seg 1 XIP movie builder r1 argument',stock_val=96,target_val=None if ref else z)]
    return dict(entries=records+dfe,target_0x57f=None if ref else size,size_basis='Candidate 6144*4104 + 3072*zaf_h, not the stock allocation formula. Applies only to the A5 pair.',parent_bytes=56623104,per_child_ceiling=28311552,
        terminator='0x9010',raw_pitch=dict(stock_max_B_per_row=6169,expanded_max_B_per_row=7077,basis='4000 rows without overhead; allocated pitch unknown. Capacity is not availability.'),excluded='0x8de0 is outside group 0xa5',output_plane_bytes=(27648000 if ref else 12288000),native_output=('0x43f -> 0x580' if ref else '0x2d9 -> 0x3f1'),
        bk4=dict(key='0x00fa0182',bank1='0x4110c4000',bank2='0x809a08e00',cp='0x09a08e00',regions=inp.banks),runtime_tables=['0x024be2f0','0x02696294','0x026d1058','0x026d3058'],
        dfe=dict(descriptor='0x323314',dispatch='0x327548',movie='0x327f98 r1=0x60',donor='0x327ed0 r1=0x72',qualification='Tuple zaf_h and builder argument are separate inputs; changing the call argument alone does not establish a working DFE configuration.'),
        class3_bss=dict(base='0x1b02da0',first=['0x1b02e64','0x1b02e66','0x1b02e68'],output=['0x1b02e6c','0x1b02e6e','0x1b02e70'],stock_first=[3840,2160,'0x43e'],stock_output=[3840,2160,'0x2d9'],split='0x1b03058',note='Runtime fields; no file offsets.'))


def encoder(inp,ref):
    name=('ogfile2560_hs_s_v2','ogfile57r300m1_v4')[ref]; design=load(REF/(name+'.json'))['patches']; w=inp.verify
    av=[]; sites=[]; comb=[]; pairs=[]
    for r in w['av_entries'][name]:
        p=design[r['index']]; ex=r['kind']=='A3-clip'; off=integer(r['a9']); delta=0xea20 if ex else 0xed50
        require(integer(p['file_off'])+delta==off and p['old']==r['design_old'] and p['kind']==r['kind'],'AV correspondence')
        target = bytes.fromhex(p['new'])[:8] + le(23, 4) if ex else bytes.fromhex(p['new'])
        clip_meta = dict(source_class_id=16, target_class_id=23, class_id_shift='+7',
                         class_note='Maps via A9 III native 3840x2160 row 5 (0x390564, class 23); native 3:2 has no dedicated row and downstream class branch remains unverified') if ex else {}
        av.append(inp.row(AV,off,r['a9_stock'],target,kind=r['kind'],design_index=r['index'],source_file_off=p['file_off'],shift=hex(delta),**clip_meta))
    a7sites={integer(p['file_off']):p for p in design if p['binary']==MP}
    for r in w['mux_sites']:
        loc=r['a9m3']['offset']; ins=next(v for v in r['a9m3']['window'] if v['off']==loc); old=bytes.fromhex(ins['bytes']);p=a7sites.get(integer(r['a7m4']['offset']));new=old
        if p:
            # Port MOVZ immediate, not the donor destination register.
            word=int.from_bytes(bytes.fromhex(p['new']),'little');new=le((word&~31)|(old[0]&31),4)
        sites.append(inp.row(MP,loc,old,new,kind=r['kind'],role=r['role'],stock_asm=ins['asm']))
    table=w['combination_tables']['a9m3'];width,height=(5760,3840) if ref else (3840,2560)
    for r in table['rows']:
        old=bytes.fromhex(r['stock']);idx=r['index'];new=bytearray(old)
        origin=integer(w['combination_tables']['a7m4']['rows'][idx]['offset'])
        for pos,p in a7sites.items():
            if p['kind']=='L1-comb' and origin<=pos<origin+len(old):
                delta=pos-origin;prev=bytes.fromhex(p['old']);after=bytes.fromhex(p['new'])
                require(old[delta:delta+len(prev)]==prev and len(after)==len(prev),'combination mismatch')
                new[delta:delta+len(prev)]=after
        comb.append(inp.row(MP,r['offset'],old,new,index=idx,height_file_off=hex(integer(r['offset'])+6),role='reference_extension' if idx==9 else 'combination'))
    if not ref:
        for r in inp.si:
            pairs.append(dict(index=r['index'],key=r['key'],fps=r['fps'],role='reference_extension',entries=[inp.row(AV,r[k],r[raw],kind=k) for k,raw in [('A1_desc','A1_raw'),('A2_profile','A2_raw')]]))
    return dict(design=name,av_entries=av,mpr_sites=sites,combination_symbol=table['symbol'],combination_base=table['va'],combination_rows=comb,si_pairs=pairs,class_id=23)


def display(inp,ref):
    return dict(entries=[inp.row(CP,va-BASE,'0000260080029401',None if ref else struct.pack('<4H',0,0,640,480),kind='AF rectangle',segment='2 DRAM') for va in (0x115d44c,0x115d4c4,0x115d53c)]+[inp.row(CP,0x1fb678-BASE,'03000000',None if ref else le(0,4),kind='optional VDF fit',segment='1 XIP')])


def rows(tree):
    if isinstance(tree,dict):
        if 'stock_hex' in tree: yield tree
        else:
            for v in tree.values(): yield from rows(v)
    elif isinstance(tree,list):
        for v in tree: yield from rows(v)


def coexist(layers,inp):
    # Full records, not just changed fields. Coordinates are normalized to CP VA.
    regions={(integer(r['va']),len(bytes.fromhex(r['stock_hex']))) for r in rows(layers) if r['binary']==CP and 'formula' not in r}
    regions.update((va,3000) for va in TILES.values() if 'tiles' in layers['A'])
    spans=[(0x108f20,0xe0),(0x10a000,6*4096),(0x110000,24*4096),(0x670aac,4),(0x670ac0,4),(0x115114c,4)]
    overlaps=[[hex(a),hex(c)] for a,n in sorted(regions) for c,m in spans if a<c+m and c<a+n]
    local=None
    if COMBINED.is_file():
        other=COMBINED.read_bytes();local=[hex(a) for a,n in sorted(regions) if other[a-BASE:a-BASE+n]!=inp.stock[CP][a-BASE:a-BASE+n]]
    return dict(checked_spans=len(regions),cp_regions=[[hex(a),n] for a,n in sorted(regions)],custom_lut_spans=[[hex(a),n] for a,n in spans],static_collisions=overlaps,combined_image_collisions=local,w9_historical='0/13 core regions in FAT-staged image; not an active NOR comparison')


def build(inp,idx):
    ref=idx==2;b=int(idx!=0); track='ABC'[idx]
    if ref:
        gap={s:dict(total_outside=len(v['og57_extra_changes']),horizontal_count=len(v['og57_horizontal_subset']),horizontal_offsets=v['og57_horizontal_subset'],classification_counts=v['og57_extra_axis_counts']) for s,v in inp.geom['sides'].items()}
        a=dict(status='reference only; no reconstructed tile',step_v=4267,pad_h=4020,phase_cases=[dict(pout_h=h,ph_v=((4020-1)*4096-(h-1)*4267)//2) for h in (3852,3856)],og57n_v1_unresolved=gap)
    else:
        a=geometry(inp,b);a.update(sensor=sensor(inp,b),s0_base='0x013aec8c',lookup='First matching u32 key ordinal from [ctx+8], count [ctx+4]; reject 0xff. Use ordinal to index S0; S0 value selects the register column.',column=(7,3)[b],donor=('0x5002','0xa301')[b],timing=dict(table='0x117b434',selector='0x1228f5d',row1=4168,role='informational; not a VMAX write'))
    layers=dict(A=a,B=buffers(inp,b,ref),C=encoder(inp,ref),D=display(inp,ref)); coll=coexist(layers,inp)
    return dict(schema_version=1,track=track,status='reference_only' if ref else 'offline_candidate',camera='Sony ILCE-9M3',firmware='4.00',model_id='0x20030005',sensor='IMX810',sensor_array=[6000,4000],
        recording=dict(raster=[5760,3840] if ref else [3840,2560],formats=['HEVC 300M M=1'] if ref else ['XAVC HS','XAVC S'],rates=['23.98p','29.97p','25p'] if not ref else [],headroom=dict(raster=[6000,4000],plane_bytes=30000000,native_bytes=53084160,qualified=False) if ref else None),
        address_rules=dict(cp='file_off = va - 0x108000',av='va = 0xffffffc001000000 + file_off'),stock_files=inp.identity,layers=layers,counts={k:sum(1 for _ in rows(v)) for k,v in layers.items()},coexistence=coll,
        assumptions_and_hw_checks=['Confirm actual 6018 vs 6000 horizontal width emission and retained horizontal tile partition.','Resolve 0x1080d48 word 0 for each mode.','Resolve 0x1082cc4 f4/f11 before changing them.','Verify DmmCfg 0x580 unit-slot identity.','Verify active Cetus OSPI-NOR hash independently of FAT-staged /cp/cpapp-b.bin.',r'CX89600_ALLLANG.bin BK4 Bank 1 0x00fa0182=0x4110c4000, Bank 2 0x00fa0182=0x809a08e00 [0x19000 B], paired with Bank 2 preload manifest 0x00fa0080 row 3 [part=0x8 \DmmCfg.bin, flg=0x05000000]; bootloader table-walker still unverified; W13-A/W14-D PARTIAL_WITH_EXACT_LEADS'])


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out-dir',type=Path,default=OUT);args=parser.parse_args(); dst=args.out_dir.resolve()
    forbidden=[ROOT.parent/'unpacked',REF.parents[3],EVID,ROOT/'output',ROOT/'ssh-channel']
    require(not any(dst==p or p in dst.parents for p in forbidden),'read-only source directory')
    inp=Inputs(); specs=[build(inp,i) for i in range(3)]
    a,b,_=specs;b['diff_vs_col7']={k:[a['layers']['A']['target_geometry'][k],v] for k,v in b['layers']['A']['target_geometry'].items() if v!=a['layers']['A']['target_geometry'][k]};b['diff_vs_col7']['column']=[7,3]
    dst.mkdir(parents=True,exist_ok=True)
    for spec,name in zip(specs,NAMES):
        text=json.dumps(spec,ensure_ascii=True,separators=(',',':'),allow_nan=False);require(('1410' + '53') not in text,'excluded selector');p=dst/name
        require(not p.is_symlink() and (not p.exists() or p.stat().st_nlink==1),'refusing linked output')
        with p.open('w',encoding='utf-8',newline='\n') as f: f.write(text+'\n')
        print(spec['track'],name,spec['counts'], 'CP spans',spec['coexistence']['checked_spans'])
    for k,v in inp.identity.items():print(k,v['size'],v['sha256'])
    for s in specs[:2]:
        for side,t in s['layers']['A']['tiles'].items():print(s['track'],side,t['stock_sha256'],t['lrc_reconstructed_sha256'])


if __name__=='__main__': main()
