/* ============================================================================
 * Sony ILCE-9M3 (4.00) CP Open Gate Thumb-2 Control Gates (.og_ctl.gates)
 *
 * Placed strictly in OG_CTL_RX [0x00126F00, 0x00128000):
 *   1. a9og_gate_startset_wrap (@ 0x00323800, 4-byte BL):
 *        Chains W26B 0x0011A100 (Start-Set 6F/70 selector) then calls
 *        a9og_cp_on_startset_done() to stamp acquired_gen & clear reconfig_pending.
 *   2. a9og_gate_drive_cmp (@ 0x0052DC76, 4-byte BL replacing `bl #0xbc480a`):
 *        Returns 0 ("drive changed") while reconfig_pending != 0 so Sony's own
 *        Movie Standby sequencer tears down & re-acquires Start-Set natively!
 *   3. a9og_gate_fmt_complete (@ 0x00385360, 6-byte B.W+NOP replacing
 *        `ldr r2, [r0, #0xc]; ldrb.w r3, [r2, #0xdc4]`):
 *        Holds PID_SET_MOVIE_FORMAT completion while reconfig_pending != 0
 *        (bounded by 120-tick watchdog), then resumes stock 0x00385366.
 *   4. Weak call bridges to CLUT_RX_HI stubs 0x0011BE01 (Upper RAM 31 B delta)
 *        and 0x0011AA01 (96 B Scalar OB tracker reset).
 * ============================================================================ */

    .syntax unified
    .thumb
    .section .og_ctl.gates, "ax", %progbits
    .align 2

    .weak a9og_call_upper_ram_delta
    .type a9og_call_upper_ram_delta, %function
    .thumb_func
a9og_call_upper_ram_delta:
    movw    r12, #0xBE01
    movt    r12, #0x0011
    bx      r12

    .weak a9og_call_ob_reset
    .type a9og_call_ob_reset, %function
    .thumb_func
a9og_call_ob_reset:
    movw    r12, #0xAA01
    movt    r12, #0x0011
    bx      r12

    .weak a9og_inner_startset
    .type a9og_inner_startset, %function
    .thumb_func
a9og_inner_startset:
    movw    r12, #0xA101
    movt    r12, #0x0011
    bx      r12

    .weak a9og_stock_bc480a
    .type a9og_stock_bc480a, %function
    .thumb_func
a9og_stock_bc480a:
    movw    r12, #0x480B
    movt    r12, #0x00BC
    bx      r12

    .weak a9og_stock_bc488e
    .type a9og_stock_bc488e, %function
    .thumb_func
a9og_stock_bc488e:
    movw    r12, #0x488F
    movt    r12, #0x00BC
    bx      r12

    .weak a9og_stock_vdf_is_active
    .type a9og_stock_vdf_is_active, %function
    .thumb_func
a9og_stock_vdf_is_active:
    movw    r12, #0x4A29
    movt    r12, #0x0072
    bx      r12

    .weak a9og_stock_vdf_recompute
    .type a9og_stock_vdf_recompute, %function
    .thumb_func
a9og_stock_vdf_recompute:
    movw    r12, #0x56D7
    movt    r12, #0x0072
    bx      r12

    /* ---------- Hook A: Start-Set Selector Wrapper @ 0x00323800 ----------
     * Entry: r0 = mode_code ([r4+4]), r4 = Movie object (0x13a6694 or 0x13a6754)
     * Exit:  r0 = 4-word Start-Set bundle pointer, r4..r11 preserved */
    .global a9og_gate_startset_wrap
    .type a9og_gate_startset_wrap, %function
    .thumb_func
a9og_gate_startset_wrap:
    push    {r1, r2, r3, r4, r5, r6, lr}
    mov     r5, r0                      /* save mode_code */
    bl      a9og_inner_startset         /* 0x0011A100(r0=mode_code, r4=movie_obj) */
    mov     r6, r0                      /* save selected bundle */
    mov     r0, r5                      /* arg0: mode_code */
    mov     r1, r4                      /* arg1: movie_obj */
    bl      a9og_cp_on_startset_done
    mov     r0, r6                      /* return selected bundle */
    pop     {r1, r2, r3, r4, r5, r6, pc}

    /* ---------- Hook B: Native Movie Drive Comparator @ 0x0052DC76 ----------
     * Replaces `bl #0xbc480a`. Entry: r0 = active_cfg, r1 = req_cfg.
     * Exit: r0 = 0 (force re-acquire) or stock 0x00BC480A(r0, r1). */
    .global a9og_gate_drive_cmp
    .type a9og_gate_drive_cmp, %function
    .thumb_func
a9og_gate_drive_cmp:
    push    {r0, r1, r2, r3, r12, lr}
    bl      a9og_cp_should_force_reconfig
    cmp     r0, #0
    pop     {r0, r1, r2, r3, r12, lr}
    bne     1f
    b       a9og_stock_bc480a
1:
    movs    r0, #0                      /* config changed -> trigger native teardown */
    bx      lr

    /* ---------- Hook B2: Native Movie Hot-Switch Comparator @ 0x0052DCC0 ----------
     * Replaces `bl #0xbc488e`. While reconfig_pending != 0, returns 0 so Sony clears
     * [sb+0x1d71] and runs a full cold sensor/LOKI stop + Start-Set re-acquire instead
     * of a hot switch (which splits dual-pipe 0x820->0x7E2 preview left/right purple). */
    .global a9og_gate_hot_switch_cmp
    .type a9og_gate_hot_switch_cmp, %function
    .thumb_func
a9og_gate_hot_switch_cmp:
    push    {r0, r1, r2, r3, r12, lr}
    bl      a9og_cp_should_force_reconfig
    cmp     r0, #0
    pop     {r0, r1, r2, r3, r12, lr}
    bne     1f
    b       a9og_stock_bc488e
1:
    movs    r0, #0                      /* disallow hot-switch -> full sensor stop/start */
    bx      lr

    /* ---------- Hook C: PID_SET_MOVIE_FORMAT Completion Gate @ 0x00385360 ----------
     * Replaces 6 B (`c268 92f8c43d`: ldr r2,[r0,#0xc]; ldrb.w r3,[r2,#0xdc4]).
     * Entry: r0 = ctx, r1 = reply_buf.
     * Exit:  returns 0 while reconfig_pending != 0; otherwise resumes 0x00385366. */
    .global a9og_gate_fmt_complete
    .type a9og_gate_fmt_complete, %function
    .thumb_func
a9og_gate_fmt_complete:
    push    {r0, r1, r2, r3, r12, lr}
    bl      a9og_cp_should_hold_fmt_done
    cmp     r0, #0
    pop     {r0, r1, r2, r3, r12, lr}
    bne     1f
    ldr     r2, [r0, #0xc]
    ldrb.w  r3, [r2, #0xdc4]
    movw    r12, #0x5367
    movt    r12, #0x0038
    bx      r12
1:
    movs    r0, #0                      /* still reconfiguring; poll again next tick */
    bx      lr

    /* ---------- Hook D: VDF DevCmdOutv::Execute Aspect Refresh @ 0x001FE13A ----------
     * Replaces 4-byte `d8f80000` (`ldr.w r0, [r8]`) right after subsys->vt+0xac()==0
     * & subsys->vt+0xd4()!=1 and right BEFORE vt+0x24..vt+0x34 (0x1311/0x1318 & 0xF020).
     * Entry: r5 = SubsystemAccessorIf *subsys, r8 = DevCmdOutv *this, [sp+#0x1c] = dev_id.
     * Fast path (vdf_dirty_mask == 0): 5 instructions, zero stack usage.
     * Exit:  r0 = [r8], r4..r11 & sp preserved, returns to 0x001FE13E. */
    .global a9og_gate_vdf_outv
    .type a9og_gate_vdf_outv, %function
    .thumb_func
a9og_gate_vdf_outv:
    movw    r0, #0x1E88
    movt    r0, #0x0011
    ldrb    r1, [r0, #61]               /* g_a9og_cp.vdf_dirty_mask */
    cbz     r1, 1f
    push    {r2, r3, r12, lr}
    ldr     r0, [sp, #0x2c]             /* caller [sp + 0x1c] = dev_id (+0x10 for 4 regs) */
    mov     r1, r5                      /* arg1 = subsys */
    bl      a9og_cp_maybe_refresh_vdf
    pop     {r2, r3, r12, lr}
1:
    ldr.w   r0, [r8]                    /* displaced stock instruction @ 0x001FE13A */
    bx      lr
