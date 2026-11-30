"""Run the packaged ordinary EVF Gamma producer and mode-2 reader in the CP VM
that really accepted both look requests. Never inject an eligibility bit or call
the research EVF adapter. No device or other ISP stage is emulated."""
import argparse
import hashlib
import json
import struct
from contextlib import ExitStack
from pathlib import Path

from test_evf_selected_gamma import component_modules, APWithCP, ap, cp
import factory_evf_rebuild as producer
import factory_evf_mode2 as consumer
import test_evf_gamma_reuse as slots
from factory_evf_st_row import produced_params


def run(folder):
    with ExitStack() as stack:
        return run_pair(folder,stack)

def run_pair(folder,stack):
    c,a=component_modules(folder)
    image=(folder/'cp/cpapp-b.bin').read_bytes()
    files={n+'.json':(ap.ROOT/'build/a7m4-public-looks'/('filters_fuji_'+n+'.json')).read_bytes()
           for n,_ in slots.LOOKS}
    for n,digest in slots.LOOKS:
        assert hashlib.sha256(files[n+'.json']).hexdigest()==digest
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
    peer.call(peer.syms['a9clut_cp_boot_init'])
    assert host.request(ap.REQ_SCAN)==0
    for i in range(2): assert host.request(ap.REQ_IMPORT,i,i)==0
    # Replay the same already-observed native ordinary mode for all looks.
    params=produced_params(producer.STOCK.read_bytes(),1,0)
    assert params[0]==params[0x36]==1
    outputs=[]
    origin='a9clut_gate_live_style' in peer.syms
    if origin:
        from test_packaged_live_adjustments import attach_live
        from factory_live_origin_receive import LiveOriginReceiver
        tx=stack.enter_context(attach_live(host,folder))
        rx=LiveOriginReceiver(peer,image)
    for slot in (None,0,1,None):
        if slot is None: assert host.request(ap.REQ_OFF)==0
        else: assert host.request(ap.REQ_PREVIEW,slot)==0
        status,bank,marker,*_=peer.send_rpc(cp.OP_STATUS,701+len(outputs))
        assert status==0 and (marker==0 if slot is None else marker==0xc0+bank)
        if origin:
            record=tx.send_style()
            assert rx.receive(record)==(slot is not None), record.hex()
        before=mu.mem_read(slots.ACTIVE,1)[0]
        # After the initial stock rebuild the ordinary parameters do not change.
        # Selection and Off must work without a synthetic dirty request.
        mu.mem_write(slots.PARAMS,(b'\0'+params[1:]) if origin and outputs else params)
        step(producer.ENTRY,slots.AFTER_READY)
        assert mu.mem_read(slots.SLOTS[before^1]+slots.READY,1)==bytes([1])
        step(consumer.PUBLISH,consumer.AFTER_PUBLISH,gate)
        assert mu.mem_read(slots.ACTIVE,1)==bytes([before^1])
        step(consumer.ENTRY,peer.RET_SENTINEL,consumer.ARGS)
        y=bytes(mu.mem_read(consumer.OUT+consumer.OUT_Y0,4)+
                mu.mem_read(consumer.OUT+consumer.OUT_Y_REST,slots.Y_SIZE-4))
        assert struct.unpack_from('<I',y,512)[0]>0
        outputs.append((marker,y))
    assert outputs[1][0]!=outputs[2][0] and outputs[0][1]==outputs[-1][1]
    authored=[bytes(json.loads(raw)['parameters']['live']['gamma']['records'][0])[:slots.Y_SIZE]
              for raw in files.values()]
    assert authored[0]!=authored[1]
    return dict(component_sha256=hashlib.sha256(image).hexdigest(),
                cases=['Off','ACROS','Velvia','Off'],acknowledged_markers=[m for m,_ in outputs],
                observed_y_sha256=[hashlib.sha256(y).hexdigest() for _,y in outputs],
                authored_y_sha256=[hashlib.sha256(y).hexdigest() for y in authored],
                matches_authored=[outputs[i+1][1]==y for i,y in enumerate(authored)],
                distinct_selected_outputs=outputs[1][1]!=outputs[2][1])

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('folder',type=Path)
    p.add_argument('--require-authored',action='store_true',
                   help='fail unless both 100%% recipe curves reach the ordinary reader')
    args=p.parse_args()
    result=run(args.folder)
    print(json.dumps(result,indent=2))
    if args.require_authored and not all(result['matches_authored']):
        raise SystemExit('Ordinary mode-2 Gamma did not consume the two selected curves.')
