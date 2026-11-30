    .syntax unified
    .thumb
    .section .text.live_origin, "ax", %progbits
    .p2align 2

/* 0x38749C: 01 7A 47 F6 C8 30. B.W plus one 16-bit NOP at the site.
 * Keep the native caller's LR; the shared leaf also serves still batches. */
    .global a9clut_gate_live_style
    .type a9clut_gate_live_style, %function
    .thumb_func
a9clut_gate_live_style:
    mov     r1, lr
    b.w     a9clut_cp_live_style
    .size a9clut_gate_live_style, .-a9clut_gate_live_style

    .global a9clut_cp_stock_live_style
    .type a9clut_cp_stock_live_style, %function
    .thumb_func
a9clut_cp_stock_live_style:
    ldrb    r1, [r0, #8]
    movw    r0, #0x7bc8
    movw    r12, #0x74a3
    movt    r12, #0x0038
    bx      r12
    .size a9clut_cp_stock_live_style, .-a9clut_cp_stock_live_style

    .macro defaults gate, thunk, save, fp, resume, hi
    .global \gate
    .type \gate, %function
    .thumb_func
\gate:
    ldr     r2, =\thunk
    b.w     a9clut_cp_live_defaults
    .size \gate, .-\gate

    .type \thunk, %function
    .thumb_func
\thunk:
    push    \save
    add     r7, sp, #\fp
    movw    r12, #\resume
    movt    r12, #\hi
    bx      r12
    .size \thunk, .-\thunk
    .endm

/* 0x384B58: F0 B5 03 AF (initialization, including the 0x384BCA
 * defaults image copy to 0x16B7BC8).
 * 0x384F7C: B0 B5 02 AF (saved settings restore).
 * 0x95C99A: B0 B5 02 AF (defaults helper, including the 0x95C21C write).
 * Nested reset guards veto eligibility until all writers have returned. */
    defaults a9clut_gate_live_init, .Lstock_init, "{r4-r7,lr}", 12, 0x4b5d, 0x0038
    defaults a9clut_gate_live_restore, .Lstock_restore, "{r4,r5,r7,lr}", 8, 0x4f81, 0x0038
    defaults a9clut_gate_live_defaults, .Lstock_defaults, "{r4,r5,r7,lr}", 8, 0xc99f, 0x0095
    .ltorg
