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

    .global a9clut_cp_send_reply
    .type a9clut_cp_send_reply, %function
    .thumb_func
a9clut_cp_send_reply:
    /* Stock CP->AP reply sender @ 0x0095AAEA (Thumb-2, bit0=1) */
    movw    r12, #0xAAEB
    movt    r12, #0x0095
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
    push    {r0, r1, r2, r3, lr}
    bl      a9clut_cp_rpc_dispatch
    cmp     r0, #0
    beq     1f
    add     sp, #4
    movs    r0, #1
    pop     {r1, r2, r3, pc}
1:
    pop     {r0, r1, r2, r3, lr}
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
    cmp     r1, #0xC0
    blo     1f
    cmp     r1, #0xFE
    bhi     1f
    push    {r0, r1, r2, r3, lr}
    movs    r3, #0                  /* is_live = 0 */
    bl      a9clut_cp_cc1_gate
    cmp     r0, #0
    beq     2f
    pop     {r0, r1, r2, r3, pc}
2:
    pop     {r0, r1, r2, r3, lr}
1:
    push    {r4, r5, r6, r7, lr}
    add     r7, sp, #0x0c
    push.w  {r8, sb, fp}
    movw    r12, #0xB8BD
    movt    r12, #0x007A
    bx      r12

/* ---------- Hook 3: CC1 Coefficients Live/Aux @ 0x007ABC0C ----------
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
    push    {r0, r1, r2, r3, lr}
    mov     r2, r3                  /* ctx is in r3 at 0x7ABC0C (r2 is mode 0/1) */
    ldr     r3, [sp, #8]            /* original r2 -> is_live (1=live, 0=photo) */
    bl      a9clut_cp_cc1_gate
    cmp     r0, #0
    beq     2f
    pop     {r0, r1, r2, r3, pc}
2:
    pop     {r0, r1, r2, r3, lr}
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
    cmp     r3, #0xC0
    blo     1f
    cmp     r3, #0xFE
    bhi     1f
    push    {r0, r1, r2, r3, lr}
    bl      a9clut_cp_blk13_gate
    cmp     r0, #0
    beq     2f
    pop     {r0, r1, r2, r3, pc}
2:
    pop     {r0, r1, r2, r3, lr}
1:
    push    {r4, r5, r6, r7, lr}
    add     r7, sp, #0x0c
    push.w  {r8, sb, sl, fp}
    movw    r12, #0xB66B
    movt    r12, #0x007A
    bx      r12

/* ---------- Hook 5: Gamma Row Selector @ 0x00482C20 ----------
 * Displaced 8 bytes @ 0x482C20..0x482C28:
 *   f0 b5 / 03 af / 2d e9 00 0b
 * Resume target: 0x00482C29 (Thumb-2). */
    .global a9clut_gate_gamma
    .type a9clut_gate_gamma, %function
    .thumb_func
a9clut_gate_gamma:
    push    {r0, r1, r2, r3, lr}
    ldr     r12, [sp, #20]          /* 5th arg out_row2 on caller stack */
    sub     sp, #8
    str     r12, [sp, #0]
    bl      a9clut_cp_gamma_gate
    add     sp, #8
    cmp     r0, #0
    beq     1f
    pop     {r0, r1, r2, r3, pc}
1:
    pop     {r0, r1, r2, r3, lr}
    push    {r4, r5, r6, r7, lr}
    add     r7, sp, #0x0c
    push.w  {r8, sb, fp}
    movw    r12, #0x2C29
    movt    r12, #0x0048
    bx      r12

/* ---------- Hook 6: P3 Style Selector @ 0x00248E94 ----------
 * Passes custom style marker 0xC0..0xFE cleanly into out[0] (`r1[0]`).
 * Uses r12 ONLY + pointer guard so stock passthrough alters ZERO argument regs.
 * Displaced 8 bytes @ 0x248E94..0x248E9C:
 *   d0 b5 / 02 af / d0 e9 00 3e
 * Resume target: 0x00248E9D (Thumb-2). */
    .global a9clut_gate_p3_sel
    .type a9clut_gate_p3_sel, %function
    .thumb_func
a9clut_gate_p3_sel:
    cbz     r0, 1f
    ldr     r12, [r0]
    cmp     r12, #0x00100000
    blo     1f
    ldrb.w  r12, [r12, #0x2e]
    cmp     r12, #0xC0
    blo     1f
    cmp     r12, #0xFE
    bhi     1f
    strb.w  r12, [r1, #0]           /* color_id = custom marker 0xC0..0xFE */
    movs    r12, #0
    strb.w  r12, [r1, #1]
    strb.w  r12, [r1, #7]
    bx      lr
1:
    push    {r4, r6, r7, lr}
    add     r7, sp, #8
    ldrd    r3, lr, [r0]
    movw    r12, #0x8E9D
    movt    r12, #0x0024
    bx      r12

/* ---------- Hook 7: 405-Grid Producer @ 0x00245B78 ----------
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
    push    {r0, r1, r2, r3, lr}
    mov     r2, r12                 /* arg2 = color_id (0xC0..0xFE) */
    sub     sp, #16
    add     r3, sp, #4              /* &out_ptr */
    add     r12, sp, #8             /* &out_enable */
    str     r12, [sp, #0]
    bl      a9clut_cp_grid_gate
    add     sp, #16
    pop     {r0, r1, r2, r3, pc}
1:
    push    {r4, r5, r6, r7, lr}
    add     r7, sp, #0x0c
    push.w  {r8, sb, sl, fp}
    movw    r12, #0x5B81
    movt    r12, #0x0024
    bx      r12

/* ---------- Hook 8: GFW Snapshot Freeze Pinning @ 0x00BA57AC ----------
 * Hooked right after stock copies [r0+0xAEC] -> [r6+0xB0C] (0xBA57AC..0xBA57B4).
 * Pins capture snapshot owner `r6` with custom marker `r1`. */
    .global a9clut_gate_gfw_pin
    .type a9clut_gate_gfw_pin, %function
    .thumb_func
a9clut_gate_gfw_pin:
    ldr.w   r1, [r0, #0xaec]
    str.w   r1, [r6, #0xb0c]
    push    {r0, r1, r2, r3, lr}
    mov     r0, r6
    bl      a9clut_cp_cap_pin
    pop     {r0, r1, r2, r3, pc}

/* ---------- Hook 9: MakerNote Safe Fallback @ 0x00259B5C ----------
 * Temporarily maps private custom style 0xC0..0xFE at [[r0]+0x3F] -> stock FL2 (0x13)
 * while stock 0x259B5C builds EXIF MakerNote tags, then restores original byte.
 * Uses r12 ONLY + pointer guards on fast path (zero reg clobber).
 * Displaced 8 bytes @ 0x259B5C..0x259B64:
 *   f0 b5 / 03 af / 2d e9 00 0f
 * Resume target: 0x00259B65 (Thumb-2). */
    .global a9clut_gate_makernote
    .type a9clut_gate_makernote, %function
    .thumb_func
a9clut_gate_makernote:
    cbz     r0, 1f
    ldr     r12, [r0]
    cmp     r12, #0x00100000
    blo     1f
    ldrb.w  r12, [r12, #0x3f]
    cmp     r12, #0xC0
    blo     1f
    cmp     r12, #0xFE
    bhi     1f
    push    {r4, r5, lr}
    ldr     r4, [r0]                /* save struct ptr */
    mov     r5, r12                 /* save original custom marker */
    movs    r12, #0x13              /* stock FL2 */
    strb.w  r12, [r4, #0x3f]
    bl      2f                      /* invoke stock 0x259B5C body */
    strb.w  r5, [r4, #0x3f]         /* restore original custom marker */
    pop     {r4, r5, pc}
1:
2:
    push    {r4, r5, r6, r7, lr}
    add     r7, sp, #0x0c
    push.w  {r8, sb, sl, fp}
    movw    r12, #0x9B65
    movt    r12, #0x0025
    bx      r12
