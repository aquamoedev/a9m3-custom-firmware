/* ============================================================================
 * Sony A9M3 (4.00) CP Thumb-2 Hook Gates & Stock Interworking Bridges
 * Every hook falls straight through to exact displaced stock instructions when
 * input is a stock Creative Look or standard IPC message.
 * ============================================================================ */

    .syntax unified
    .thumb
    .section .text.gates, "ax", %progbits
    .align 2

/* ---------- Stock Interworking Bridges (ARM / Thumb-2) ---------- */

    .global a9clut_cp_malloc
    .type a9clut_cp_malloc, %function
    .thumb_func
a9clut_cp_malloc:
    /* Stock SOLID_malloc @ 0x0066F5A0 (ARM mode, even address) */
    movw    r12, #0xF5A0
    movt    r12, #0x0066
    bx      r12

    .global a9clut_cp_free
    .type a9clut_cp_free, %function
    .thumb_func
a9clut_cp_free:
    /* Stock SOLID_free @ 0x0066F640 (ARM mode, even address) */
    movw    r12, #0xF640
    movt    r12, #0x0066
    bx      r12

/* Native OSAL message operations. The LUT worker uses allocation policy 0,
 * as the stock optional reply at 0x15677E does for this AP destination. */
    .macro clut_msg_op name, lo, hi
    .global \name
    .type \name, %function
    .thumb_func
\name:
    movw    r12, #\lo
    movt    r12, #\hi
    bx      r12
    .endm
    clut_msg_op a9clut_cp_msg_alloc, 0xb39d, 0x005b
    clut_msg_op a9clut_cp_msg_set_source, 0x6a43, 0x00c8
    clut_msg_op a9clut_cp_msg_send, 0xacd1, 0x005b
    clut_msg_op a9clut_cp_msg_release, 0xb499, 0x005b

    .global a9clut_cp_msg_size
    .type a9clut_cp_msg_size, %function
    .thumb_func
a9clut_cp_msg_size:
    /* Stock osal_msg_size(msg) @ 0x00C86CAC (Thumb-2). */
    movw    r12, #0x6CAD
    movt    r12, #0x00C8
    bx      r12

    .global a9clut_cp_cc1_delta_helper
    .type a9clut_cp_cc1_delta_helper, %function
    .thumb_func
a9clut_cp_cc1_delta_helper:
    /* Stock CC1 dynamic delta helper @ 0x007AB992 (Thumb-2, bit0=1) */
    movw    r12, #0xB993
    movt    r12, #0x007A
    bx      r12

/* ---------- Hook 1: CP IPC Dispatcher @ 0x0038E2AC ----------
 * Displaced 8 bytes @ 0x38E2AC..0x38E2B4:
 *   f0 b5       push {r4, r5, r6, r7, lr}
 *   03 af       add  r7, sp, #0xc
 *   2d e9 00 0b push.w {r8, sb, fp}
 * Resume target: 0x0038E2B5 (Thumb-2). */
    .global a9clut_gate_ipc
    .type a9clut_gate_ipc, %function
    .thumb_func
a9clut_gate_ipc:
    push    {r0-r4, lr}
    bl      a9clut_cp_rpc_dispatch
    cmp     r0, #0
    beq     1f
    add     sp, #4
    movs    r0, #1
    pop     {r1-r4, pc}
1:
    pop     {r0-r4, lr}
    push    {r4, r5, r6, r7, lr}
    add     r7, sp, #0x0c
    push.w  {r8, sb, fp}
    movw    r12, #0xE2B5
    movt    r12, #0x0038
    bx      r12

/* ---------- Hook 2: CC1 Coefficients Photo @ 0x007AB8B4 ----------
 * Displaced 8 bytes @ 0x7AB8B4..0x7AB8BC:
 *   f0 b5       push {r4, r5, r6, r7, lr}
 *   03 af       add  r7, sp, #0xc
 *   2d e9 00 0b push.w {r8, sb, fp}
 * Resume target: 0x007AB8BD (Thumb-2). */
    .global a9clut_gate_cc1_photo
    .type a9clut_gate_cc1_photo, %function
    .thumb_func
a9clut_gate_cc1_photo:
    cbnz    r1, 3f
    b.w     a9clut_unified_cc1
3:  cmp     r1, #0xC0
    blo     1f
    cmp     r1, #0xFE
    bhi     1f
    push    {r0-r4, lr}
    movs    r3, #0                  /* is_live = 0 */
    bl      a9clut_cp_cc1_gate
    cmp     r0, #0
    beq     2f
    pop     {r0-r4, pc}
2:
    pop     {r0-r4, lr}
    /* Stock has no CC1 entry for a private bank index. Its caller reads
     * all 24 halfwords even if the stock selector returns without writing. */
    movs    r1, #0
1:
    push    {r4, r5, r6, r7, lr}
    add     r7, sp, #0x0c
    push.w  {r8, sb, fp}
    movw    r12, #0xB8BD
    movt    r12, #0x007A
    bx      r12

/* ---------- Hook 3: CC1 16-halfword auxiliary result @ 0x007ABC0C ----------
 * Displaced 8 bytes @ 0x7ABC0C..0x7ABC14:
 *   f0 b5 / 03 af / 2d e9 00 0b
 * Resume target: 0x007ABC15 (Thumb-2). */
    .global a9clut_gate_cc1_live
    .type a9clut_gate_cc1_live, %function
    .thumb_func
a9clut_gate_cc1_live:
    cmp     r1, #0xC0
    blo     1f
    cmp     r1, #0xFE
    bhi     1f
    /* The offline packet projector admits only native ST. An aux-table
     * index (r2) does not identify photo/live. Leave both output groups
     * to the stock ST implementation until the branch identity is known. */
    movs    r1, #0
1:
    push    {r4, r5, r6, r7, lr}
    add     r7, sp, #0x0c
    push.w  {r8, sb, fp}
    movw    r12, #0xBC15
    movt    r12, #0x007A
    bx      r12

/* ---------- Hook 4: Block13 Matrix Expansion @ 0x007AB662 ----------
 * Displaced 8 bytes @ 0x7AB662..0x7AB66A:
 *   f0 b5 / 03 af / 2d e9 00 0f
 * Resume target: 0x007AB66B (Thumb-2). */
    .global a9clut_gate_blk13
    .type a9clut_gate_blk13, %function
    .thumb_func
a9clut_gate_blk13:
    cbnz    r3, 3f
    b.w     a9clut_unified_matrix
3:  cmp     r3, #0xC0
    blo     1f
    cmp     r3, #0xFE
    bhi     1f
    push    {r0-r4, lr}
    bl      a9clut_cp_blk13_gate
    cmp     r0, #0
    beq     2f
    pop     {r0-r4, pc}
2:
    pop     {r0-r4, lr}
    movs    r3, #0                  /* Native matrix mode 0 on declined private selector. */
1:
    push    {r4, r5, r6, r7, lr}
    add     r7, sp, #0x0c
    push.w  {r8, sb, sl, fp}
    movw    r12, #0xB66B
    movt    r12, #0x007A
    bx      r12

/* Unhooked originals: same prologues, resume beyond patched entry. */
.global a9clut_stock_cc1
.type a9clut_stock_cc1, %function
.thumb_func
a9clut_stock_cc1:
    push {r4-r7,lr}
    add r7,sp,#12
    push.w {r8,r9,r11}
    ldr.w pc, .Lstock_cc1
.p2align 2
.Lstock_cc1: .word 0x7ab8bd
.global a9clut_stock_matrix
.type a9clut_stock_matrix, %function
.thumb_func
a9clut_stock_matrix:
    push {r4-r7,lr}
    add r7,sp,#12
    push.w {r8-r11}
    ldr.w pc, .Lstock_matrix
.p2align 2
.Lstock_matrix: .word 0x7ab66b

.global a9clut_gate_grid405_store
.type a9clut_gate_grid405_store, %function
.thumb_func
a9clut_gate_grid405_store:
    push.w {r0-r3,r12,lr}
    sub sp,sp,#8
    str r9,[sp]                    /* fifth C argument: buffer index */
    add r0,sp,#8                  /* native saved r0/r1/r2 */
    mov r1,r5
    mov r2,r4
    mov r3,r8
    bl a9clut_unified_grid
    add sp,sp,#8
    pop.w {r0-r3,r12,lr}
    cmp r2,#0                     /* displaced store must retain CMP semantics */
    str.w r2,[r5,#0x184]
    ldr.w pc,.Lgrid_store_return
.p2align 2
.Lgrid_store_return: .word 0x245ccf

/* ---------- Hook 6: 405-Grid Producer @ 0x00245B78 ----------
 * Checks color_id = [[r1+8]+4] using r12 ONLY + pointer guards (zero reg clobber).
 * Displaced 8 bytes @ 0x245B78..0x245B80:
 *   f0 b5 / 03 af / 2d e9 00 0f
 * Resume target: 0x00245B81 (Thumb-2). */
    .global a9clut_gate_grid405
    .type a9clut_gate_grid405, %function
    .thumb_func
a9clut_gate_grid405:
    cbz     r1, 1f
    ldr     r12, [r1, #8]
    cmp     r12, #0x00100000
    blo     1f
    ldrb.w  r12, [r12, #4]
    cmp     r12, #0xC0
    blo     1f
    cmp     r12, #0xFE
    bhi     1f
    push    {r0-r4, lr}
    mov     r2, r12                 /* color_id */
    ldr     r1, [r1, #8]            /* actual descriptor */
    bl      a9clut_cp_set_custom_grid
    pop     {r0-r4, pc}
1:
    push    {r4, r5, r6, r7, lr}
    add     r7, sp, #0x0c
    push.w  {r8, sb, sl, fp}
    movw    r12, #0x5B81
    movt    r12, #0x0024
    bx      r12
