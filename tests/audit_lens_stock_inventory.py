"""Deterministic bounded static inventory, NOT proof of exhaustive runtime flow.

Scans every halfword for Thumb MOVW/MOVT seeds and direct BL/B.W candidates.
Walks local branches for exact register-materialized 0x300AF byte addresses.
Calls are not followed; ABI volatile registers are invalidated. Indexed accesses,
conditional mutations, unknown opcodes and budgets remain explicit limitations.
Does not execute target code or change firmware. JSON goes to stdout only.
"""
from collections import defaultdict,deque
import json
from pathlib import Path
import struct
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.arm import ARM_OP_REG,ARM_OP_IMM,ARM_OP_MEM,ARM_REG_R0,ARM_REG_R1,ARM_REG_R2,ARM_REG_R3,ARM_REG_R12,ARM_REG_LR,ARM_REG_PC,ARM_REG_SP
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_lens_archived_cadence import ARCHIVES,decode,second_offset
from lens_unlock_replay import builder

PARAM=0x1B77C2A
TARGETS=(0x554D54,0xBD18A2,0xBD193E,0xBD1884,0xB2FC7C,0xB2FDD4,0xB2FE16,
         0xB2887C,0xB28810,0xB28922,0xB28974,0xB2F074,0xB2F0CC,0xB2E62E,
         0xB2FE22,0xB2FE6E,0xB3013E,0xB3017E,0xB301B6,0xB301E0,0xB301FA,0xB30308)
VOLATILE={ARM_REG_R0,ARM_REG_R1,ARM_REG_R2,ARM_REG_R3,ARM_REG_R12,ARM_REG_LR}


def imm16(h1,h2):return ((h1&15)<<12)|(((h1>>10)&1)<<11)|(((h2>>12)&7)<<8)|(h2&255)


def inventory():
    raw=builder.STOCK_CPAPP.read_bytes();builder.verify_stock(raw)
    base=builder.CP_LOAD_BASE;md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);md.detail=True
    seeds=[];edges=defaultdict(list)
    for off in range(0,len(raw)-3,2):
        h1,h2=struct.unpack_from('<HH',raw,off)
        if h1&0xf800==0xf000 and h2&0xd000 in (0x9000,0xd000):
            s=(h1>>10)&1;j1=(h2>>13)&1;j2=(h2>>11)&1
            imm=(s<<24)|((1^(j1^s))<<23)|((1^(j2^s))<<22)|((h1&1023)<<12)|((h2&2047)<<1)
            if s:imm-=1<<25
            dest=base+off+4+imm
            if dest in TARGETS:
                ins=list(md.disasm(raw[off:off+4],base+off))
                if len(ins)==1 and ins[0].mnemonic in ('bl','b.w'):edges[dest].append(base+off)
        if h1&0xfbf0!=0xf240:continue
        lo=imm16(h1,h2)
        if not PARAM&65535<=lo<(PARAM&65535)+256:continue
        reg=(h2>>8)&15
        # Verify intervening instructions do not clobber seed register.
        first=next(md.disasm(raw[off:off+4],base+off),None)
        if first is None:continue
        capreg=first.operands[0].reg
        for i in md.disasm(raw[off+4:off+28],base+off+4):
            if i.mnemonic=='movt' and i.operands[0].reg==capreg:
                val=(i.operands[1].imm<<16)|lo
                if PARAM<=val<PARAM+256:seeds.append((base+off,i.address+i.size,capreg,val))
                break
            if capreg in i.regs_access()[1] or i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL):break
    accesses={};stops=[]
    for seed,pc,reg,val in seeds:
        todo=deque([(pc,((reg,val),))]);seen=set();budget=0
        while todo and budget<2500:
            pc,state=todo.popleft()
            if (pc,state) in seen:continue
            seen.add((pc,state));budget+=1
            if not base<=pc<base+len(raw) or abs(pc-seed)>0x5000:
                stops.append({'seed':hex(seed),'pc':hex(pc),'reason':'span'});continue
            ins=next(md.disasm(raw[pc-base:pc-base+4],pc,count=1),None)
            if ins is None:stops.append({'seed':hex(seed),'pc':hex(pc),'reason':'decode'});continue
            values=dict(state);ops=ins.operands
            for op in ops:
                if op.type==ARM_OP_MEM and op.mem.base in values and ins.mnemonic.startswith(('ldr','str')):
                    address=values[op.mem.base]+op.mem.disp
                    width=1 if ins.mnemonic.startswith(('ldrb','ldrsb','strb')) else 2 if ins.mnemonic.startswith(('ldrh','ldrsh','strh')) else 8 if ins.mnemonic.startswith(('ldrd','strd')) else 4
                    offset=address-PARAM
                    if 0<=offset<256:
                        row={'pc':hex(pc),'bytes':ins.bytes.hex(),'text':ins.mnemonic+' '+ins.op_str,
                             'offset':offset,'width':width,'indexed':bool(op.mem.index),'seed':hex(seed)}
                        accesses[(pc,offset)]=row
            if ins.group(CS_GRP_CALL):
                values={r:v for r,v in values.items() if r not in VOLATILE}
                stops.append({'seed':hex(seed),'pc':hex(pc),'reason':'call not followed; callee effects unknown'})
            elif ins.group(CS_GRP_RET) or ins.mnemonic in ('bx','pop','pop.w') and (ARM_REG_PC in ins.regs_access()[1] or ins.mnemonic=='bx'):
                continue
            elif ins.group(CS_GRP_JUMP):
                immediate=[op.imm for op in ops if op.type==ARM_OP_IMM]
                if immediate:todo.append((immediate[-1],state))
                else:stops.append({'seed':hex(seed),'pc':hex(pc),'reason':'indirect jump'})
                if ins.mnemonic in ('b','b.w') or not immediate:continue
            else:
                updates={}
                if len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_REG:
                    if ins.mnemonic in ('mov','mov.w') and ops[1].reg in values:updates[ops[0].reg]=values[ops[1].reg]
                    if ins.mnemonic in ('add','add.w','adds','sub','sub.w','subs') and len(ops)==3 and ops[2].type==ARM_OP_IMM and ops[1].reg in values:
                        updates[ops[0].reg]=values[ops[1].reg]+(-1 if ins.mnemonic.startswith('sub') else 1)*ops[2].imm
                if ins.cc not in (0,15):updates={} # fail closed for conditional register mutations
                for r in ins.regs_access()[1]:values.pop(r,None)
                values.update(updates)
            if values:todo.append((pc+ins.size,tuple(sorted(values.items()))))
        if todo:stops.append({'seed':hex(seed),'reason':'2500-state budget','remaining_states':len(todo)})
    blob=(ARCHIVES/'CX89601_CN2.bin').read_bytes();param=decode(blob,second_offset(blob),0x300af)
    byte_map=[]
    for offset,value in enumerate(param):
        uses=[r for r in accesses.values() if not r['indexed'] and r['offset']<=offset<r['offset']+r['width']]
        byte_map.append({'offset':hex(offset),'value':value,'bounded_accesses':uses,
                         'meaning':'unknown unless separately proven in analysis document'})
    pointers={}
    for target in TARGETS:
        pattern=struct.pack('<I',target|1);locs=[];pos=raw.find(pattern)
        while pos>=0:
            locs.append(hex(base+pos));pos=raw.find(pattern,pos+1)
        pointers[hex(target)]=locs
    return {'stock_sha256':builder.sha256(raw),'parameter_sha256':builder.sha256(param),
            'direct_thumb_candidates':{hex(t):[hex(x) for x in edges[t]] for t in TARGETS},
            'literal_thumb_pointer_occurrences':pointers,'parameter_seed_count':len(seeds),
            'parameter_accesses':sorted(accesses.values(),key=lambda x:int(x['pc'],16)),
            'parameter_bytes':byte_map,'stops':stops,
            'coverage':'all 256 byte values; bounded candidate uses, NOT exhaustive semantics or runtime reachability',
            'limitations':['Raw code/data separation not globally proven; candidates need native context verification',
                           'ARM/indirect calls, aliases through memory, computed indices, callbacks not exhausted',
                           'Callee-saved registers modeled by ABI only; callee memory effects unknown']}


def render_markdown(report):
    """All bytes remain present even when no static use is recovered."""
    lines=['# Stock parameter and direct-reference inventory','',
           '**Bounded static inventory, not an exhaustive semantic reconstruction.**','',
           'Generated by [audit script](<../tests/audit_lens_stock_inventory.py>).',
           'CP SHA-256: `'+report['stock_sha256']+'`.',
           'Parameter SHA-256: `'+report['parameter_sha256']+'`.','',
           '## Direct Thumb BL/B.W candidates','',
           'Every halfword scanned; no candidate is promoted to runtime reachability.',
           'Indirect calls, ARM instructions and reconstructed pointers remain outside coverage.','',
           '| Target | Direct source sites |','|---|---|']
    for target,sites in report['direct_thumb_candidates'].items():
        lines.append('| `'+target+'` | '+(', '.join('`'+s+'`' for s in sites) or 'none found')+' |')
    lines+=['','## All 256 bytes','',
            'Values are official CN2 second-region 300AF; all twelve regions agree.',
            'Offsets 92..D1 are four 16-byte cadence rows; see main analysis for pointer formulas.',
            'Blank/zero bytes are NOT assumed padding. Local access absence is not proof of no use.',
            'Candidates below stop at unsupported flow; see machine-readable output for all stop reasons.','',
            '| Offset | Byte | Bounded candidate reads/writes |','|---|---|---|']
    for row in report['parameter_bytes']:
        refs=sorted({use['pc'] for use in row['bounded_accesses']},key=lambda v:int(v,16))
        lines.append('| `'+row['offset']+'` | `'+format(row['value'],'02x')+'` | '+(', '.join('`'+r+'`' for r in refs) or 'unknown / no recovered local access')+' |')
    lines+=['','## Coverage limits','',f"Materialized parameter seeds: {report['parameter_seed_count']}; bounded accesses: {len(report['parameter_accesses'])}.",
            'The pointer-table consumers in 554D54 are separately proven by native replay; they are not direct address-materialization seeds.',
            'Field names, aliases through calls, computed access and ownership require further review.',
            'This ledger intentionally does not label unexplained bytes as unused or as artificial caps.']
    return '\n'.join(lines)+'\n'


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--render':
        print(render_markdown(json.loads(Path(sys.argv[2]).read_text(encoding='utf-8-sig'))),end='')
    else:
        print(json.dumps(inventory(),indent=2))
