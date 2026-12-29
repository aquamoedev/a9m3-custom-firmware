"""Independent, offline W13-B acceptance checks (no firmware writes)."""
import collections
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
DEV=ROOT.parent/'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev'
REF=ROOT.parent/'a7iv-open-gate-test/windows/tools/modding/designs'
OUT=ROOT/'docs/open-gate/specs'
FILES={'cpapp-b.bin':('nflasha8_unpacked',20872312,'5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'),
       'DmmCfg.bin':('nflasha8_unpacked',47900,'d97184e00d5ad247c4ec34909678666c33a351fb3cf54743e604ec7fa822da5e'),
       'av-cam.bin':('nflasha3_unpacked',13342472,'a0b15e2573eff03e57c9d5c976bd99fd1e5b8b6a037c27a3ad338f0f215cfb27'),
       'libmpr.so':('nflasha15_unpacked/lib',3528696,'b06e09a6bccb70e5a18fd3210a9b27717c932e16ee38b24e8539bb38d7c9aefd')}
PATHS={k:DEV/d/k for k,(d,_,_) in FILES.items()}
HAVE=all(p.is_file() for p in PATHS.values()); MISSING='unpacked stock not installed'
COMBINED=ROOT/'output/a9m3-combined/cp/cpapp-b.bin'
NAMES=['a9m3_400_4k32_col7_spec.json','a9m3_400_4k32_col3_spec.json','a9m3_400_57k32_reference_spec.json']
LRC_HASH=[('db6ba30baba215ce249440ba29ebfdafc9f44db8f653f8c05f831f976a5f7336','5be993ee8fa83e6e67c0f437eb950a3ce8e4dd18b43c17cb3b4cf047a5302328'),('39c613d372608edebecd33e2a6ab88a381f3aa280e9485793d3a2f74010bdc48','1ecc749d56e5d36ea8a496df975772ae6eac65706238996e4e64f3a13b1497c7')]


def entries(x):
    if isinstance(x,list):
        for v in x: yield from entries(v)
    if isinstance(x,dict):
        if 'stock_hex' in x: yield x
        for v in x.values(): yield from entries(v)


def u16(buf,offset): return struct.unpack_from('<H',buf,offset)[0]
def digest(b): return hashlib.sha256(b).hexdigest()
def load(p): return json.loads(p.read_bytes())


class OpenGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec=[load(OUT/n) for n in NAMES]
        cls.stock={k:p.read_bytes() for k,p in PATHS.items() if p.is_file()}

    def test_schema_and_scope(self):
        for i,s in enumerate(self.spec):
            self.assertEqual((s['track'],s['firmware'],s['model_id'],s['sensor_array']),('ABC'[i],'4.00','0x20030005',[6000,4000]))
            self.assertNotIn(b'1410' + b'53',(OUT/NAMES[i]).read_bytes());self.assertEqual(set(s['layers']),set('ABCD'))
            self.assertEqual(s['counts'],{k:len(list(entries(layer))) for k,layer in s['layers'].items()})
            checks=s['assumptions_and_hw_checks'];self.assertEqual(len(checks),6)
            for term in ('6018','0x1080d48','0x1082cc4','0x580','OSPI-NOR','PARTIAL_WITH_EXACT_LEADS'):self.assertTrue(any(term in c for c in checks),term)
            for site in s['layers']['C']['mpr_sites']:
                if site['target_hex'] == site['stock_hex']:
                    continue
                with self.subTest(track=s['track'], site=site['file_off']):
                    word, = struct.unpack('<I', bytes.fromhex(site['target_hex']))
                    stock_word, = struct.unpack('<I', bytes.fromhex(site['stock_hex']))
                    self.assertEqual((word >> 23) & 0x1ff, 0x0a5)
                    self.assertEqual(word & 31, stock_word & 31)
            if i<2:
                self.assertEqual(s['recording']['rates'],['23.98p','29.97p','25p']);self.assertEqual(s['recording']['formats'],['XAVC HS','XAVC S']);self.assertEqual(s['recording']['raster'],[3840,2560])
            else:
                self.assertEqual(s['status'],'reference_only');self.assertEqual(s['recording']['raster'],[5760,3840]);self.assertEqual(s['recording']['headroom']['raster'],[6000,4000]);self.assertNotIn('tiles',s['layers']['A'])
                self.assertEqual([(h['pout_h'],h['ph_v']) for h in s['layers']['A']['phase_cases']],[(3852,14803),(3856,6269)])
                for side,extra,horiz in [('L',150,60),('R',161,61)]:
                    gap=s['layers']['A']['og57n_v1_unresolved'][side];self.assertEqual((gap['total_outside'],gap['horizontal_count'],len(set(gap['horizontal_offsets']))),(extra,horiz,horiz))
        self.assertEqual(self.spec[1]['diff_vs_col7']['zaf_h'],[96,114])

    @unittest.skipUnless(HAVE,MISSING)
    def test_original_identities_and_every_declared_stock_byte(self):
        av = self.stock['av-cam.bin']
        self.assertEqual(struct.unpack_from('<III', av, 0x390564), (3840, 2160, 23))
        classes = [struct.unpack_from('<I', av, row + 12)[0] for row in range(0x390510, 0x390630, 16)]
        self.assertEqual(classes.count(16), 0)
        for k,(_,size,expected) in FILES.items():
            self.assertEqual((len(self.stock[k]),digest(self.stock[k])),(size,expected),k)
            for s in self.spec:self.assertEqual(s['stock_files'][k],{'sha256':expected,'size':size})
        for s in self.spec:
            for layer in 'ABCD':
                count=0
                for r in entries(s['layers'][layer]):
                    off=int(r['file_off'],16);k=r['binary'];data=bytes.fromhex(r['stock_hex']);self.assertTrue(data)
                    self.assertGreaterEqual(off,0);self.assertEqual(self.stock[k][off:off+len(data)],data,(s['track'],layer,k,off));count+=1
                    if k!='DmmCfg.bin':self.assertEqual(int(r['va'],16),off+{'cpapp-b.bin':0x108000,'av-cam.bin':0xffffffc001000000,'libmpr.so':0}[k])
                self.assertEqual(count,s['counts'][layer])

    def test_sensor_donors_and_memory(self):
        for b,s in enumerate(self.spec[:2]):
            a=s['layers']['A'];m=s['layers']['B']; self.assertEqual(a['column'],(7,3)[b]); self.assertLessEqual(m['target_0x57f']*2,56623104)
            for mode in ('0x820','0x8c0'):
                by={r['kind']:r for r in a['sensor'] if r['mode']==mode}
                self.assertEqual(by['S0']['target_hex'],('07000000','03000000')[b]);self.assertEqual(by['S0']['va'],{'0x820':'0x13aecd4','0x8c0':'0x13aecd8'}[mode])
                for label,width,height,hs,vs in [('S1/S5/S6',6000,(3996,4000)[b],6144,4104),('S10',3048,(224,678)[b],3072,(231,687)[b])]:
                    w=struct.unpack('<19H',bytes.fromhex(by[label]['target_hex']));self.assertEqual((w[4],w[13],sum(w[:8]),sum(w[8:])),(width,height,hs,vs))
                self.assertEqual([int.from_bytes(bytes.fromhex(by[k]['target_hex']),'little') for k in ('S2','S7','S8')],([6,42,59],[22,13,37])[b]);self.assertEqual(by['S4']['target_hex'][:-4],by['S4']['stock_hex'][:-4]);self.assertEqual(by['S4']['target_hex'][-4:],'1600')
            kids=[r for r in m['entries'] if r['kind']=='group_a5_child'];self.assertEqual([r['file_off'] for r in kids],['0x8fe8','0x8ffc'])
            for r in kids:self.assertEqual(struct.unpack_from('<I',bytes.fromhex(r['target_hex']),12)[0],m['target_0x57f'])
            af=s['layers']['D']['entries'];self.assertEqual([int(r['va'],16) for r in af],[0x115d44c,0x115d4c4,0x115d53c,0x1fb678]);self.assertEqual([r['target_hex'] for r in af[:3]],['000000008002e001']*3)

    @unittest.skipUnless(HAVE,MISSING)
    def test_lrc_reconstruction_geometry_and_twelve_invariants(self):
        cp=self.stock['cpapp-b.bin']; donor=[p for p in load(REF/'ogsq_v3.json')['patches'] if p.get('kind')=='R']; self.assertEqual(len(donor),2)
        for b,s in enumerate(self.spec[:2]):
            planes=[]
            for side_idx,side in enumerate(('L','R')):
                tile=s['layers']['A']['tiles'][side];base=(0xcf3de0,0xcf4998)[side_idx];orig=cp[base:base+3000];self.assertEqual(digest(orig),tile['stock_sha256']);new=bytearray(orig)
                allowed={i for i in range(0,3000,2) if u16(bytes.fromhex(donor[side_idx]['old']),i)!=u16(bytes.fromhex(donor[side_idx]['new']),i)}
                fields=tile['fields'];self.assertEqual(collections.Counter(r['group'] for r in fields),{'geometry':159,'align8':4,'zaf_pix':17});self.assertEqual({int(r['offset'],16) for r in fields},allowed)
                covered=set()
                for r in fields:
                    off=int(r['offset'],16);val=bytes.fromhex(r['target_hex']);self.assertEqual(r['dtype'],{2:'u16',4:'u32'}[len(val)]);self.assertEqual(r['target_val'],int.from_bytes(val,'little'));self.assertEqual(r['stock_val'],int.from_bytes(orig[off:off+len(val)],'little'));self.assertEqual(base+off,int(r['file_off'],16));span=set(range(off,off+len(val)));self.assertFalse(covered&span);covered|=span;new[off:off+len(val)]=val
                self.assertEqual(len(covered),tile['covered_bytes']);self.assertEqual(digest(new),LRC_HASH[b][side_idx]);self.assertEqual(digest(new),tile['lrc_reconstructed_sha256']);self.assertEqual(sum(i!=j for i,j in zip(orig,new)),tile['changed_bytes']);self.assertTrue(all(new[j]==orig[j] for j in range(3000) if j not in covered))
                for buf,g in [(orig,s['layers']['A']['stock_geometry']),(new,s['layers']['A']['target_geometry'])]:
                    v=lambda i:u16(buf,i);z=v(0x1de);self.assertEqual(z,g['zaf_h']);self.assertEqual(v(0x290),z);self.assertEqual(v(0x2a0),z+g['S1_vsum']-1);self.assertEqual(v(0x310),z+4)
                    self.assertEqual(v(0x1ee),v(0x1e6));self.assertEqual(v(0x1e6),z-2);self.assertEqual(v(0x208),v(0x210));self.assertEqual(v(0x210),v(0x218));self.assertEqual(v(0x208),(z-2)//2);self.assertEqual(v(0x320),v(0x310));self.assertEqual(v(0x314),v(0x318)-1);self.assertEqual(v(0x2b6),v(0x318));self.assertEqual(v(0x318)-v(0x310),v(10));self.assertEqual(v(0x300)-v(0x318),v(14));self.assertEqual(v(0x300)-v(0x310),v(6));self.assertEqual([v(i) for i in (0x30c,0x31c,0x32e)],[v(0x300)-1]*3);self.assertEqual([v(i) for i in (0x698,0xa48,0xae8,0xb88)],[((v(14)+15)//16)*8]*4)
                    margin=(v(0x77c)-1)*4096-(v(0x780)-1)*v(0x784);self.assertGreaterEqual(margin,0);self.assertEqual(margin//2,struct.unpack_from('<I',buf,0x78c)[0]);self.assertEqual(v(0x78c),g['ph_v'])
                planes.append([(u16(orig,j),u16(new,j)) for j in sorted(allowed)])
            self.assertEqual(*planes)
        phase=lambda h:((h-1)*4096-2481*6644)//2
        self.assertEqual((phase(4020),phase(4028)),(-10970,5414))

    def test_av_mux_and_reference_extensions(self):
        for i,s in enumerate(self.spec):
            c=s['layers']['C'];av=c['av_entries'];self.assertEqual(len(av),296 if i==2 else 101)
            for r in av:self.assertEqual(int(r['file_off'],16)-int(r['source_file_off'],16),0xea20 if r['kind']=='A3-clip' else 0xed50)
            ex,=[r for r in av if r['kind']=='A3-clip'];self.assertEqual(ex['file_off'],'0x390524');self.assertEqual(ex['stock_hex'],'00200000e010000003000000');self.assertEqual(ex['target_hex'],('80160000000f000017000000' if i==2 else '000f0000000a000017000000'));self.assertNotIn('0x390564',[r['file_off'] for r in av]);self.assertEqual(c['class_id'],23)
            sites={int(r['file_off'],16):r for r in c['mpr_sites']};self.assertEqual(set(sites),{0x11cb40,0x21fd24,0x21fd28,0x21fe54,0x21fe58,0x2212b8,0x222750,0x222b78,0x222bc4,0x222d50});self.assertEqual(sites[0x11cb40]['stock_hex'],'2090801a');self.assertEqual(sites[0x21fd24]['target_hex'],'05e08152' if i==2 else '05408152')
            self.assertEqual(len(c['combination_rows']),12);self.assertEqual([r['file_off'] for r in c['combination_rows']],[hex(0x2ce3d8+24*j) for j in range(12)]);self.assertEqual(c['combination_rows'][9]['target_hex'],c['combination_rows'][9]['stock_hex'])
            if i<2:self.assertEqual(len(c['si_pairs']),15);self.assertTrue(all(r['role']=='reference_extension' and len(r['entries'])==2 and all('target_hex' not in e for e in r['entries']) for r in c['si_pairs']))

    def test_coexistence(self):
        for s in self.spec:
            c=s['coexistence'];regions=[(int(a,16),n) for a,n in c['cp_regions']];self.assertEqual(len(regions),c['checked_spans']);self.assertEqual(c['static_collisions'],[])
            for a,n in regions:
                for start,size in c['custom_lut_spans']:
                    start=int(start,16);self.assertTrue(a+n<=start or start+size<=a)
            for r in entries(s):
                if r['binary']=='cpapp-b.bin':
                    va=int(r['va'],16);self.assertTrue(any(a<=va and va+len(bytes.fromhex(r['stock_hex']))<=a+n for a,n in regions))

    @unittest.skipUnless(HAVE and COMBINED.is_file(),'optional combined Custom-LUT or stock image absent')
    def test_actual_combined_image(self):
        other=COMBINED.read_bytes();cp=self.stock['cpapp-b.bin'];self.assertEqual(len(cp),len(other))
        for s in self.spec:
            for a,n in s['coexistence']['cp_regions']:
                off=int(a,16)-0x108000;self.assertEqual(other[off:off+n],cp[off:off+n],a)

    @unittest.skipUnless(HAVE,MISSING)
    def test_reproducible_text_only(self):
        # Keep test products under the workspace and inherit its Windows ACL.
        from uuid import uuid4
        d=OUT/('test-regen-'+uuid4().hex)
        d.mkdir()
        try:
            subprocess.run([sys.executable,'-B',str(ROOT/'tools/generate_open_gate_specs.py'),'--out-dir',str(d)],check=True,stdout=subprocess.PIPE)
            self.assertEqual(sorted(p.name for p in d.iterdir()),sorted(NAMES))
            for n in NAMES:self.assertEqual((OUT/n).read_bytes().replace(b'\r\n',b'\n'),(d/n).read_bytes().replace(b'\r\n',b'\n'))
        finally:
            for n in NAMES:(d/n).unlink(missing_ok=True)
            d.rmdir()

    @unittest.skipUnless(HAVE,MISSING)
    def test_4k32_50_60p_candidate_spec(self):
        p=OUT/'a9m3_400_4k32_50_60p_candidate_spec.json'
        raw=p.read_bytes()
        self.assertNotIn(b'1410' + b'53',raw)
        s=json.loads(raw)
        self.assertEqual((s['status'],s['camera'],s['firmware'],s['recording']['raster']),('offline_candidate_hold','Sony ILCE-9M3','4.00',[3840,2560]))
        cp=self.stock['cpapp-b.bin']
        ss=s['cp_layer_summary']['start_set']
        self.assertEqual((ss['mode_code'],ss['struct_va'],ss['stock_record_counts']),('0x70','0xfcc0d0',[20,23,6,9]))
        ptrs=struct.unpack_from('<4I',cp,0xfcc0d0-0x108000)
        self.assertEqual([struct.unpack_from('<3I',cp,x-0x108000)[2] for x in ptrs],[20,23,6,9])
        anchors=s['cp_layer_summary']['table_anchors']
        self.assertEqual(len(anchors),5)
        for name,r in anchors.items():
            off=int(r['file_off'],16);stk=bytes.fromhex(r['stock_hex'])
            self.assertEqual(int(r['va'],16),off+0x108000,name)
            self.assertEqual(cp[off:off+len(stk)],stk,name)
        av_mpr=s['av_mpr_layer']['entries']
        self.assertEqual(len(av_mpr),277)
        seen={}
        for r in av_mpr:
            k=r['binary'];off=int(r['file_off'],16);stk=bytes.fromhex(r['stock_hex']);tgt=bytes.fromhex(r['target_hex'])
            self.assertEqual(len(stk),len(tgt))
            self.assertEqual(self.stock[k][off:off+len(stk)],stk,(k,r['file_off']))
            self.assertEqual(int(r['va'],16),off+{'av-cam.bin':0xffffffc001000000,'libmpr.so':0}[k])
            for i,b in enumerate(tgt):
                key=(k,off+i)
                if key in seen:self.assertEqual(seen[key],b,key)
                seen[key]=b
        track_a_av={int(r['file_off'],16) for r in self.spec[0]['layers']['C']['av_entries'] if r['kind'] in ('A1-desc','A2-prof')}
        cand_av={int(r['file_off'],16) for r in av_mpr if r['binary']=='av-cam.bin' and r['field'].startswith(('A1','A2'))}
        self.assertEqual(track_a_av&cand_av,set())


if __name__=='__main__':unittest.main()
