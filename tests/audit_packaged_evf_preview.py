"""Run the packaged ordinary EVF Gamma producer and mode-2 reader in the CP VM
that accepted the look requests. The optional ten-step audit includes a
different-grid control; the stale-style audit delays an actual AP packet
across a look change. No eligibility injection, device or other ISP stages.
"""
import argparse
import hashlib
import json
import struct
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from test_evf_selected_gamma import component_modules, APWithCP, ap, cp
import factory_evf_rebuild as producer
import factory_evf_mode2 as consumer
import test_evf_gamma_reuse as slots
from factory_evf_st_row import produced_params


@dataclass(frozen=True)
class Readback:
    marker: int
    y: bytes
    divisions: tuple[int, ...]
    x: tuple[int, ...]
    input_bounds: tuple[int, int]


def live_record(raw):
    return json.loads(raw)['parameters']['live']['gamma']['records'][0]


def cross_grid_acros(raw):
    doc = json.loads(raw)
    doc['id'] = '8a5587e1-7942-4f41-8632-a30c39b353cb'
    doc['name'] = 'ACROS grid control'
    record = doc['parameters']['live']['gamma']['records'][0]
    # Swap two adjacent subdivision exponents: preserve all 128 intervals
    # and the authored Y values, but place them at different brightnesses.
    i, j = slots.Y_SIZE + 5, slots.Y_SIZE + 6
    assert (record[i], record[j]) == (4, 5)
    record[i], record[j] = record[j], record[i]
    doc['payload_sha256'] = ap.m1.look_v2.runtime_hash(doc)
    return json.dumps(doc, ensure_ascii=False, separators=(',', ':')).encode()


def run(folder, *, ten_step=False, stale_style=False, guarded_transfer=False, factory_row=0):
    with ExitStack() as stack:
        return run_pair(folder,stack,ten_step=ten_step,stale_style=stale_style,
                        guarded_transfer=guarded_transfer,factory_row=factory_row)

def run_pair(folder,stack,*,ten_step=False,stale_style=False,guarded_transfer=False,factory_row=0,grid_observer=None):
    if ten_step and stale_style:
        raise ValueError('choose either the ten-step or stale-style audit')
    c,a=component_modules(folder)
    image=(folder/'cp/cpapp-b.bin').read_bytes()
    files={n+'.json':(ap.ROOT/'build/a7m4-public-looks'/('filters_fuji_'+n+'.json')).read_bytes()
           for n,_ in slots.LOOKS}
    for n,digest in slots.LOOKS:
        assert hashlib.sha256(files[n+'.json']).hexdigest()==digest
    names=['ACROS','Velvia']
    if ten_step:
        files['zz-acros-grid.json']=cross_grid_acros(files['acros.json'])
        names.append('ACROS grid control')
    # Eligibility checks the factory table's physical record, so a synthetic
    # table would turn this regression into a permanent negative control.
    peer=cp.CpUnicornHarness(*c,synthetic_gamma=False)
    host=APWithCP(*a,0x10000000,files)
    host.peer=peer
    mu=peer.mu
    def bad(m,kind,addr,n,value,_):
        print(f'unmapped access {kind} at {addr:#x} width {n} PC {m.reg_read(cp.A.UC_ARM_REG_PC):#x}')
        return False
    mu.hook_add(cp.uc.UC_HOOK_MEM_INVALID,bad)
    def map_pages(lo,size):
        for p in range(lo,lo+size,4096):
            if not any(start<=p<=end for start,end,_ in mu.mem_regions()): mu.mem_map(p,4096)
    def word(addr,v): mu.mem_write(addr,struct.pack('<I',v))
    def step(start,end,arg=0):
        mu.reg_write(cp.A.UC_ARM_REG_SP,peer.STACK_TOP-0x100)
        mu.reg_write(cp.A.UC_ARM_REG_LR,peer.RET_SENTINEL|1)
        mu.reg_write(cp.A.UC_ARM_REG_R0,arg)
        mu.emu_start(start|1,end,count=500000)
        assert mu.reg_read(cp.A.UC_ARM_REG_PC)==end,hex(mu.reg_read(cp.A.UC_ARM_REG_PC))
    spans=producer.CODE+slots.CODE+consumer.CONSUMER+consumer.COPY
    if guarded_transfer:
        spans+=((0xBC5254,0xBC5262),(0xBC9964,0xBC9980),(0xBC57D2,0xBC5800),
                (0xBC0F04,0xBC0F90),(0xBCB142,0xBCB154),(0xB73D82,0xB73DA0),
                (0x6757B4,0x675810))
    for lo in {p for a,b in spans for p in range(a&~4095,b,4096)}:
        assert not any(lo<=addr<lo+4096 for addr in peer.stubs)
        map_pages(lo,4096)
        mu.mem_write(lo,image[lo-slots.BASE:lo-slots.BASE+4096])
    for lo,size in ((0x02059000,0x3000),(0x0204f000,0x3000),(0x0205e000,4096),
                    (0x01ab8000,4096),(0x01bd4000,4096),(0x01b76000,4096),
                    (consumer.RAM,4096),(consumer.OUT,0xc000)):
        map_pages(lo,size)
    word(producer.CALLBACK_SLOT,producer.CALLBACK|1)
    word(consumer.CALLBACK_SLOT,0xB70453)
    word(consumer.ARGS,consumer.CONTEXT)
    word(consumer.CONTEXT+0x124,consumer.OUT)
    gate=consumer.RAM+0x400
    word(gate,1)
    if guarded_transfer:
        # A single eligible native entry and a RAM target. The timing and
        # reason for the guard changing are deliberately outside this replay.
        event=consumer.RAM+0x4000
        map_pages(event,0x2000)
        map_pages(0x01B03000,0x2000)
        mu.mem_write(event+0x14ba,b'\1')
        mu.mem_write(0x01B0364C,b'\0\0\0\0\0\1')
        word(event+0x930,consumer.CONTEXT)
        copies=[]
        mu.hook_add(cp.uc.UC_HOOK_CODE,lambda *_: copies.append(None),
                    begin=consumer.ENTRY,end=consumer.ENTRY)
        def transfer(guard):
            mu.mem_write(event+0x1099,bytes([guard]))
            mu.reg_write(cp.A.UC_ARM_REG_R4,event)
            count=len(copies)
            step(0xBC5254,0xBC5262)
            assert len(copies)-count==int(not guard)
    def destination():
        return bytes(mu.mem_read(consumer.OUT+consumer.OUT_Y0,4)+
                     mu.mem_read(consumer.OUT+consumer.OUT_Y_REST,slots.Y_SIZE-4))
    peer.call(peer.syms['a9clut_cp_boot_init'])
    assert host.request(ap.REQ_SCAN)==0
    for i in range(len(files)): assert host.request(ap.REQ_IMPORT,i,i)==0
    # Replay the same already-observed native ordinary mode for all looks.
    stock=producer.STOCK.read_bytes()
    assert factory_row in (0,10)
    params=produced_params(stock,int(factory_row==0),0)
    assert params[0]==params[0x36]==1
    outputs=[]
    origin='a9clut_gate_live_style' in peer.syms
    if ten_step or stale_style:
        assert origin, 'this audit requires the packaged native 0x402F origin bridge'
    if origin:
        from test_packaged_live_adjustments import attach_live
        from factory_live_origin_receive import LiveOriginReceiver
        tx=stack.enter_context(attach_live(host,folder))
        rx=LiveOriginReceiver(peer,image)
    def select(slot, strength=None):
        if slot is None:
            rc=host.request(ap.REQ_OFF)
        elif strength is None:
            rc=host.request(ap.REQ_PREVIEW,slot)
        else:
            settings=host.scratch+0x2100
            host.mu.mem_write(settings,struct.pack('<8hHH',*([0]*8),strength,0))
            rc=host.request(ap.REQ_PREVIEW,slot,settings=settings)
        if rc!=0:
            reply=peer.replies[-1][1] if peer.replies else None
            cp_status=struct.unpack_from('<i',reply,12)[0] if reply else None
            raise AssertionError(('preview/Off result',slot,strength,rc,'last CP status',
                                  cp_status,'recent RPC ops',host.rpc_log[-8:]))
        status,bank,marker,*_=peer.send_rpc(cp.OP_STATUS,701+len(outputs))
        assert status==0 and (marker==0 if slot is None else marker==0xc0+bank)
        return marker

    def publish(marker):
        before=mu.mem_read(slots.ACTIVE,1)[0]
        # After the initial stock rebuild the ordinary parameters do not change.
        # Selection and Off must work without a synthetic dirty request.
        mu.mem_write(slots.PARAMS,(b'\0'+params[1:]) if origin and outputs else params)
        if grid_observer: grid_observer.before(peer, image)
        step(producer.ENTRY,slots.AFTER_READY)
        assert mu.mem_read(slots.ACTIVE,1)==bytes([before])
        assert mu.mem_read(slots.SLOTS[before^1]+slots.READY,1)==bytes([1])
        step(consumer.PUBLISH,consumer.AFTER_PUBLISH,gate)
        assert mu.mem_read(slots.ACTIVE,1)==bytes([before^1])
        if guarded_transfer:
            transfer(int(len(outputs)==2))
        else:
            step(consumer.ENTRY,peer.RET_SENTINEL,consumer.ARGS)
        y=destination()
        assert struct.unpack_from('<I',y,512)[0]>0
        divisions=struct.unpack('<12I',mu.mem_read(consumer.OUT+consumer.OUT_DIVISIONS,48))
        work=slots.SLOTS[before^1]+producer.WORK
        x=struct.unpack('<129I',mu.mem_read(work+producer.X,slots.Y_SIZE))
        bounds=struct.unpack('<II',mu.mem_read(work+0x46c,8))
        outputs.append(Readback(marker,y,divisions,x,bounds))
        if grid_observer: grid_observer.after(peer)
        return outputs[-1]

    def refresh(slot, strength=None):
        marker=select(slot,strength)
        if origin:
            record=tx.send_style()
            assert rx.receive(record)==(slot is not None), record.hex()
        return publish(marker)

    recipes=[live_record(raw) for raw in files.values()]
    if ten_step:
        return check_strengths(refresh, recipes, names, params, image, factory_row)
    if stale_style:
        return check_stale_style(select, publish, refresh, tx, rx, recipes, image)
    if guarded_transfer:
        stock,a,b=refresh(None),refresh(0),refresh(1)
        ay,by=(bytes(r[:slots.Y_SIZE]) for r in recipes)
        assert a.marker!=b.marker and ay!=by and stock.y!=ay
        active=mu.mem_read(slots.ACTIVE,1)[0]
        ptr,=struct.unpack('<I',mu.mem_read(slots.SLOTS[active]+slots.GAMMA+0x0c,4))
        published=bytes(mu.mem_read(ptr,slots.Y_SIZE))
        assert (a.y,published,b.y)==(ay,by,ay), (a.y==ay,published==by,b.y==ay)
        # No new selection, native style message, curve rebuild or publish.
        transfer(0)
        delivered=destination()
        assert delivered==by and mu.mem_read(slots.ACTIVE,1)[0]==active
        off=refresh(None)
        assert off.y==stock.y
        return dict(component_sha256=hashlib.sha256(image).hexdigest(),
                    cases=['Off','ACROS','Velvia (transfer skipped)','Velvia (permitted)','Off'],
                    published_velvia=hashlib.sha256(published).hexdigest(),
                    destination_y=[hashlib.sha256(y).hexdigest() for y in
                                   (stock.y,a.y,b.y,delivered,off.y)],
                    scope='factory guard and synchronous RAM writes; schedule and display are not replayed')
    for slot in (None,0,1,None):
        refresh(slot)
    assert outputs[1].marker!=outputs[2].marker and outputs[0].y==outputs[-1].y
    authored=[bytes(record[:slots.Y_SIZE]) for record in recipes]
    assert authored[0]!=authored[1]
    return dict(component_sha256=hashlib.sha256(image).hexdigest(),
                cases=['Off',*names,'Off'],acknowledged_markers=[out.marker for out in outputs],
                observed_y_sha256=[hashlib.sha256(out.y).hexdigest() for out in outputs],
                authored_y_sha256=[hashlib.sha256(y).hexdigest() for y in authored],
                matches_authored=[outputs[i+1].y==y for i,y in enumerate(authored)],
                distinct_selected_outputs=outputs[1].y!=outputs[2].y)


def check_stale_style(select, publish, refresh, tx, rx, recipes, image):
    stock=refresh(None)
    a=refresh(0)
    assert a.y==bytes(recipes[0][:slots.Y_SIZE]) and a.y!=stock.y
    # Save a second A frame, never delivered to CP. Its rejection can't be
    # attributed to receiving the same sequence twice.
    late_a=tx.send_style()
    assert late_a[8]==0
    held_a=tx.send_style()  # distinct unsent record for A -> B -> A

    b_marker=select(1)
    assert b_marker!=a.marker
    assert not rx.direct(), 'B activation inherited the previous native ST qualification'
    before_style=publish(b_marker)
    assert before_style.y==stock.y, 'B curve reached the reader before its native style frame'

    assert not rx.receive(late_a), ('late A qualified the active B selection',late_a.hex())
    after_late_a=publish(b_marker)
    assert after_late_a.y==stock.y, 'late A changed the reader away from stock'

    fresh_b=tx.send_style()
    assert fresh_b[8]==late_a[8]==0  # Same native ST code, different private evidence.
    assert fresh_b[4:8]!=late_a[4:8] and fresh_b[9:]!=late_a[9:]
    assert rx.receive(fresh_b), ('fresh B did not qualify',fresh_b.hex())
    b=publish(b_marker)
    assert b.y==bytes(recipes[1][:slots.Y_SIZE]) and b.y not in (stock.y,a.y)
    again=select(0)
    assert again==a.marker and not rx.direct()
    wrongly_qualified=rx.receive(held_a)
    after_return=publish(again)
    assert not wrongly_qualified and after_return.y==stock.y, (
        'first A qualified the second A before its own 402F',
        held_a.hex(),hashlib.sha256(after_return.y).hexdigest())
    fresh_a=tx.send_style()
    assert rx.receive(fresh_a) and fresh_a[9:]!=held_a[9:]
    reapplied=publish(again)
    assert reapplied.y==a.y
    off=refresh(None)
    assert off==stock

    return dict(component_sha256=hashlib.sha256(image).hexdigest(),
                cases=['Off','ACROS','Velvia before 402F','Velvia after stale ACROS 402F',
                       'Velvia after fresh 402F','second ACROS after first ACROS 402F','second ACROS after fresh 402F','Off'],
                acknowledged_markers=[r.marker for r in (stock,a,before_style,after_late_a,b,after_return,reapplied,off)],
                observed_y_sha256=[hashlib.sha256(r.y).hexdigest()
                                   for r in (stock,a,before_style,after_late_a,b,after_return,reapplied,off)],
                delayed_a_402f=late_a.hex(),fresh_b_402f=fresh_b.hex(),
                matches_authored=[True,True])


def check_strengths(refresh, recipes, names, params, image, factory_row):
    from test_calibrated_strength import expected_gamma

    reference, meta=producer.FactoryEvfRebuild().rebuild(active_bank=0,params_snapshot=params)
    assert (meta.main_row,meta.column,meta.reference_row)==(factory_row,6,factory_row)
    assert reference.y==reference.direct_y
    stock_y=struct.pack('<129I',*reference.y)
    stock_div=reference.divisions
    stock_bounds=struct.unpack_from('<II',reference.raw,4+0x46c)
    authored_grids=[tuple(r[slots.Y_SIZE:slots.Y_SIZE+12]) for r in recipes]
    assert authored_grids[:2]==[stock_div,stock_div] and authored_grids[2]!=stock_div
    # Ensure this fixture rejects a blend that ignores the X coordinates.
    assert expected_gamma(recipes[2],reference.y,stock_div,50)!=expected_gamma(
        recipes[2],reference.y,authored_grids[2],50)

    cases=[]

    def verify(name, strength, actual, y, divisions, bounds):
        assert actual.divisions==divisions, (name,strength,'divisions',actual.divisions,divisions)
        assert actual.x==tuple(ap.m1.native_codec.gamma_x(list(divisions))), (name,strength,'X grid')
        assert actual.input_bounds==bounds, (name,strength,'bounds',actual.input_bounds,bounds)
        if actual.y!=y:
            got,want=(struct.unpack('<129I',r) for r in (actual.y,y))
            i=next(i for i,(a,b) in enumerate(zip(got,want,strict=True)) if a!=b)
            raise AssertionError((name,strength,'Y sample',i,got[i],want[i]))
        cases.append(dict(look=name,strength=strength,acknowledged_marker=actual.marker,
                          divisions=list(divisions),observed_y_sha256=hashlib.sha256(actual.y).hexdigest()))

    verify('Off',None,refresh(None),stock_y,stock_div,stock_bounds)
    for strength in range(10,101,10):
        for slot,(name,recipe,div) in enumerate(zip(names,recipes,authored_grids,strict=True)):
            mixed=expected_gamma(recipe,reference.y,stock_div,strength)
            expected=struct.pack('<129I',*mixed)
            authored=bytes(recipe[:slots.Y_SIZE])
            bounds=struct.unpack_from('<II',bytes(recipe),0x220)
            if strength==100:
                assert expected==authored
                expected=authored  # Keep the full-strength endpoint tied directly to the JSON.
            else:
                assert expected!=authored and expected!=stock_y
                bounds=(mixed[-1],bounds[1])
            verify(name,strength,refresh(slot,strength),expected,div,bounds)
    verify('Off',None,refresh(None),stock_y,stock_div,stock_bounds)
    return dict(component_sha256=hashlib.sha256(image).hexdigest(),factory_row=factory_row,cases=cases,
                matches_authored=[True]*len(names))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('folder',type=Path)
    p.add_argument('--require-authored',action='store_true',
                   help='fail unless both 100%% recipe curves reach the ordinary reader')
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--guarded-transfer',action='store_true',help='run the factory transfer guard on a single target')
    mode.add_argument('--ten-step',action='store_true',
                      help='check the ordinary reader at every strength against the projection oracle')
    mode.add_argument('--stale-style',action='store_true',
                      help='delay an actual ACROS 0x402F across Velvia activation and check both frames')
    p.add_argument('--factory-row',type=int,choices=(0,10),default=0,
                   help='choose the upstream mode that produces this ordinary ST Gamma row')
    args=p.parse_args()
    if args.guarded_transfer and args.require_authored:
        p.error('--guarded-transfer includes a deliberately skipped transfer')
    result=run(args.folder,ten_step=args.ten_step,stale_style=args.stale_style,
               guarded_transfer=args.guarded_transfer,factory_row=args.factory_row)
    print(json.dumps(result,indent=2))
    if args.require_authored and not all(result['matches_authored']):
        raise SystemExit('Ordinary mode-2 Gamma did not consume the two selected curves.')
