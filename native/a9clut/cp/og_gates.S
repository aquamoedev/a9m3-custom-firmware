/* ============================================================================
 * Sony ILCE-9M3 (4.00) CP Open Gate Thumb-2 Hook Gates (.text.gates / CLUT_RX)
 *
 * Hook 1 @ 0x00323800 (4 bytes: replaces `bl 0x008ea250`):
 *   Calls stock 0x8ea250(mode_code), then redirects via a9og_cp_select_startset
 *   BEFORE 0x323804 (`ldm.w r0, {r2, r3, r5, r6}`) populates Movie obj +0x34..40.
 *
 * Hook 2 @ 0x005131EE (6 bytes: replaces `cmp r4, #3; it ne; movne r1, #2`):
 *   Calls a9og_cp_want_4_scalers(). For 5.7K 3:2 executes `cmp r4, r4` (keeping
 *   r1=4 for 4 scaler units); for Stock & 4K 3:2 executes exact stock 6-byte
 *   sequence preserving exact CPSR flags and r1!
 * ============================================================================ */

    .syntax unified
    .thumb
    .section .text.gates, "ax", %progbits
    .align 2

    /* Weak so offline Unicorn test harnesses can supply a mock if desired;
     * on real firmware links straight to stock 0x008EA250 (Thumb, bit0=1). */
    .weak a9og_stock_8ea250
    .type a9og_stock_8ea250, %function
    .thumb_func
a9og_stock_8ea250:
    movw    r12, #0xA251
    movt    r12, #0x008E
    bx      r12

    /* ---------- Hook 1: Start-Set Selector @ 0x00323800 ----------
     * Entry: r0 = mode_code ([r4+4]), r4 = Movie object (0x13a6694)
     * Exit:  r0 = 4-word Start-Set bundle pointer, r4..r11 preserved */
    .global a9og_gate_startset
    .type a9og_gate_startset, %function
    .thumb_func
a9og_gate_startset:
    push    {r1, r2, r3, r4, r5, lr}
    mov     r5, r0                  /* save mode_code */
    bl      a9og_stock_8ea250       /* r0 = stock_bundle */
    mov     r2, r0                  /* arg2: stock_bundle */
    mov     r1, r4                  /* arg1: movie_obj */
    mov     r0, r5                  /* arg0: mode_code */
    bl      a9og_cp_select_startset
    pop     {r1, r2, r3, r4, r5, pc}

    /* ---------- Hook 2: Split Rule @ 0x005131EE ----------
     * Entry: r1 = 2 or 4, r4 = size class (3 for 4K/5.7K)
     * Exit:  r1 & CPSR flags match stock unless effective_mode == 5.7K 3:2 */
    .global a9og_gate_split_rule
    .type a9og_gate_split_rule, %function
    .thumb_func
a9og_gate_split_rule:
    push    {r0, r1, r2, r3, r12, lr}
    bl      a9og_cp_want_4_scalers
    cmp     r0, #0
    pop     {r0, r1, r2, r3, r12, lr}
    bne     1f
    cmp     r4, #3
    it      ne
    movne   r1, #2
    bx      lr
1:
    cmp     r4, r4                  /* Z=1, keep r1=4 (four scaler units) */
    bx      lr
