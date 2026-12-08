"""Replay the sequencer table, first callback and conditional replacement.

The sequencer index and three tail-branch inputs are fixture inputs. We run
the lookup/dispatch, not the mode scheduler. Between the two constructions
we keep their common output; only verified constructor field slices run.
The downstream EVF object replay receives the measured working-copy value.
"""
import struct
import unicorn as uc
from unicorn import arm_const as arm

from factory_evf_mode_publication import FactoryEvfRebuild, PUBLISH_SPANS, Replay, S, RAM, SP, publish, produced_params


def main():
    factory = FactoryEvfRebuild()
    spans = PUBLISH_SPANS + [
        (0x50c294,0x50c2c8),(0x512426,0x512442),(0x5125f0,0x51260a),
        (0x512706,0x51271e),(0x512f80,0x512fee)
    ]
    ctx, args, bsrc, csrc = RAM+0x40,RAM+0x180,RAM+0x200,RAM+0x300
    gate = 0x1b02f4b
    candidate = S+0x145c
    q = S+0xfb0
    for index,raw,minfo,arm_pc,first_callback,kind in [
        (0,(0x18e60f08,0x00128020,0),19,0x5125f0,0x523875,2),
        (10,(0x04927030,0x801900a0,0),9,0x5126cc,0xbc458f,0),
    ]:
        for a,b,c,command in [(0,0,0,None),(1,0,0,0x9000),(0,2,0,0x9000),(0,0,1,0xb20)]:
            vm = Replay(factory.stock,spans,data=[(0x11111a4,0x1111228)])
            vm.mu.mem_map(gate & -4096,4096,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
            vm.put(ctx+0x0c,q)
            vm.put(ctx+0x10,bsrc)
            vm.put(ctx+0x64,csrc)
            vm.put(args+0xc,0x12345)
            vm.run(0x50c294,0x50c2c8,r0=index,r1=q+0x1034,sp=SP)
            assert struct.unpack('<3I',vm.mu.mem_read(q+0x1034,12)) == raw
            vm.run(0x512426,arm_pc,r10=ctx,r1=0x1034,r7=args,sp=SP)
            assert vm.mu.reg_read(arm.UC_ARM_REG_R2) == minfo
            # m=9: omit producer calls for other constructor parameters.
            vm.run(arm_pc if index==0 else 0x512706,0x51271e,r5=candidate,r7=args,sp=SP)
            cb = vm.mu.reg_read(arm.UC_ARM_REG_R3)
            assert cb == first_callback
            vm.put(candidate+0x20,0xffffffff)
            vm.run(0xbc4524 if index==0 else 0xbc41f8,0xbc427a,r5=cb,r6=candidate)
            assert vm.word(candidate+0x20) == kind
            vm.mu.mem_write(gate,bytes([a]))
            vm.put(bsrc+0x34,b)
            vm.mu.mem_write(csrc+0x41,bytes([c]))
            vm.run(0x512f80,0x512fbc if command is None else 0x512fb8,
                   r10=ctx,r5=candidate,r7=args,r4=0x196,r9=0x285,sp=SP)
            if command is not None:
                r0,r1,r2,cb = [vm.mu.reg_read(getattr(arm,f'UC_ARM_REG_R{i}')) for i in range(4)]
                assert (r0,r1,r2,cb) == (command,0x196,0x285,0x51b6d9)
                assert struct.unpack('<5I',vm.mu.mem_read(SP,20)) == (0x12345,0,1,0,candidate)
                vm.run(0xbc41f8,0xbc427a,r5=cb,r6=vm.word(SP+16))
            observed = publish(vm,0)
            assert observed == (kind if command is None else 0)
            params = produced_params(factory.stock,observed,0)
            work,meta = factory.rebuild(active_bank=0,params_snapshot=params)
            expected = (0,130946) if observed else (10,122368)
            assert (meta.main_row,work.y[-1]) == expected and meta.column == 6
            print(f'index={index}, minfo={minfo}, first={kind}, tail={(a,b,c)}: '
                  f'published {observed}, EVF row {meta.main_row}/6, endpoint {work.y[-1]}')


if __name__ == '__main__':
    main()
