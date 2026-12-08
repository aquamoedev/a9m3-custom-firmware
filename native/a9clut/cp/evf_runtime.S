.syntax unified
.thumb

/* All guards are Thumb B.W, never BL. Keep them in one input section so
 * rooting a9evf_runtime_gate retains all of the patch destinations. */
.section .text.a9evf_runtime_gates,"ax",%progbits

.macro gate name
    .global \name
    .type \name, %function
    .thumb_func
\name:
.endm

.macro save
    push.w {r0-r3, r12, lr}
    mrs r12, APSR
    push.w {r12, lr}
.endm

.macro restore
    pop.w {r12, lr}
    msr APSR_nzcvqg, r12
    pop.w {r0-r3, r12, lr}
.endm

/* Explicit PC-relative literal: LLVM's LDR =imm pseudo rejects PC. */
.macro resume target
    ldr.w pc, .Lresume_\@
    .p2align 2
.Lresume_\@:
    .word \target
.endm

/* Fast filter for all other calls to the shared stock code. The SP
 * comparison does not dereference a foreign frame. */
.macro observe_enter depth, skip
    save
    add r0, sp, #32
    ldr r1, =a9evf_runtime_callback_sp
    ldr r1, [r1]
    add.w r2, r0, #\depth
    cmp r1, r2
    bne \skip
.endm

gate a9evf_runtime_gate
    save
    mov r0, r8
    mov r1, r10
    mov r2, r4
    bl a9evf_runtime_refresh
    cbz r0, 1f
    cmp r0, #2
    beq 2f
    restore
    resume 0x00b6e999
1:  restore
    ldrb.w r0, [r10]
    resume 0x00b6e93d
2:  restore
    resume 0x00b6e941
.size a9evf_runtime_gate, .-a9evf_runtime_gate

/* B70E86 does its original dispatch and advances cfg and block by four
 * before tail-calling the registered callback. It restores entry SP first. */
gate a9evf_runtime_factory
    push {r4, lr}
    ldr r4, =a9evf_runtime_callback_sp
    dmb ish
    str.w sp, [r4]
    add.w r3, r1, #0x1ac
    mov r2, r1
    mov r1, r0
    movs r0, #0
    ldr r4, =0x00b70e87
    blx r4
    pop {r4, pc}
.size a9evf_runtime_factory, .-a9evf_runtime_factory

gate a9evf_runtime_main_gate             /* 482F70: cmp/str */
    save
    cmp r10,#1
    bne .Lphoto_main_done
    mov r0,r4
    ldr r1,[sp,#(32+0x24)]
    mov r2,r6
    bl a9photo_gamma_main_override
    mov r6,r0
.Lphoto_main_done:
    restore
    observe_enter 0xa8, 1f
    movs r1, #1
    mov r2, r6
    movs r3, #0
    bl a9evf_runtime_event
1:  restore
    cmp r6, #0
    str r6, [sp, #0x20]
    resume 0x00482f75
.size a9evf_runtime_main_gate, .-a9evf_runtime_main_gate

gate a9evf_runtime_sources_gate          /* 48324A: source pointers and auto flag */
    observe_enter 0xa8, 1f
    ldr r1, [sp, #12]                    /* saved native r1 */
    cmp r1, #0
    ite eq
    moveq r1, #2
    movne r1, #6
    ldr r2, [r0, #0x20]                 /* X */
    ldr r3, [r0, #0x1c]                 /* Y */
    bl a9evf_runtime_event
1:  restore
    add.w r9, sp, #0x40
    resume 0x0048324f
.size a9evf_runtime_sources_gate, .-a9evf_runtime_sources_gate

gate a9evf_runtime_direct_gate           /* 48336A: entry to the 129-Y copy */
    observe_enter 0xa8, 1f
    movs r1, #3
    mov r2, r5
    movs r3, #0
    bl a9evf_runtime_event
1:  restore
    strb.w r0, [lr, #0x19]
    resume 0x0048336f
.size a9evf_runtime_direct_gate, .-a9evf_runtime_direct_gate

gate a9evf_runtime_x_fallback_gate       /* 48330E: fallback before native copy */
    observe_enter 0xa8, 1f
    movs r1, #6
    movs r2, #0
    movs r3, #0
    bl a9evf_runtime_event
1:  restore
    movw r1, #0x9f00
    resume 0x00483313
.size a9evf_runtime_x_fallback_gate, .-a9evf_runtime_x_fallback_gate

.macro late
    observe_enter 0x28, 1f
    movs r1, #5
    movs r2, #0
    mov r3, r5
    bl a9evf_runtime_event
1:  restore
.endm

gate a9evf_runtime_late_scalar_gate      /* 4837CE: modifies output controls */
    late
    str.w r1, [r5, #0x460]
    resume 0x004837d3
.size a9evf_runtime_late_scalar_gate, .-a9evf_runtime_late_scalar_gate

gate a9evf_runtime_late_curve_gate       /* 483802: overrides Y and divisions */
    late
    add.w r1, r5, #0x25c
    resume 0x00483807
.size a9evf_runtime_late_curve_gate, .-a9evf_runtime_late_curve_gate

gate a9evf_runtime_late_mode_gate        /* 48384E: mode-3 override path */
    late
    movw r0, #0xe9a8
    resume 0x00483853
.size a9evf_runtime_late_mode_gate, .-a9evf_runtime_late_mode_gate

gate a9evf_runtime_metadata_gate         /* 4839B6: raw companion table result */
    ldr.w r4, [r1, r3, lsl #2]
    save
    cmp r9,#1
    bne .Lphoto_meta_done
    mov r0,r5
    mov r1,r4
    bl a9photo_gamma_meta_override
    mov r4,r0
.Lphoto_meta_done:
    restore
    observe_enter 0x28, 1f
    movs r1, #4
    mov r2, r4
    mov r3, r5
    bl a9evf_runtime_event
1:  restore
    resume 0x004839bb
.size a9evf_runtime_metadata_gate, .-a9evf_runtime_metadata_gate
.ltorg
