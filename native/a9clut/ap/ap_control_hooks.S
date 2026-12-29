/* ============================================================================
 * Sony A9M3 (4.00) AP AArch64 PIC Trampolines, Chained Map Hooks & ASLR Helper
 * Placed at exact base of A9CLUT_AP_RX_VADDR (0x095B0000).
 * Coexists cleanly with a9csnd (0x09580000..0x095B0000) via direct PC-rel BL.
 * ============================================================================ */

    .section .text.trampolines, "ax", %progbits
    .align 4

/* 0. Runtime ASLR slide helper (a9clut_get_aslr_base == runtime ELF load bias) */
    .global a9clut_get_aslr_base
    .type a9clut_get_aslr_base, %function
a9clut_get_aslr_base:
    adr     x0, a9clut_get_aslr_base
    movz    x1, #0x095B, lsl #16
    sub     x0, x0, x1
    ret

/* 1. Startup std::map T1, T3, T4, T5, T7 chained insertion hooks
 * Calls clut_chain_t*_insert (a9csnd trampoline -> stock + a9csnd tables),
 * then inserts a9clut's own Color/Tone entries via stock clut_orig_t*_insert. */
.macro MAKE_CLUT_MAP_HOOK name, chain_fn, orig_fn, table_sym, table_bytes
    .global \name
    .type \name, %function
\name:
    stp     x19, x30, [sp, #-16]!
    mov     x19, x0
    bl      \chain_fn
    mov     x0, x19
    adrp    x1, \table_sym
    add     x1, x1, :lo12:\table_sym
    add     x2, x1, #\table_bytes
    bl      \orig_fn
    ldp     x19, x30, [sp], #16
    ret
.endm

#ifdef A9OG_MOVIE_FRAMEWORK
MAKE_CLUT_MAP_HOOK a9clut_tramp_t1_insert, clut_chain_t1_insert, clut_orig_t1_insert, a9clut_t1_entries, (3 * 16)
    .global a9clut_tramp_t2_insert
    .type a9clut_tramp_t2_insert, %function
a9clut_tramp_t2_insert:
    stp     x19, x30, [sp, #-16]!
    mov     x19, x0
    bl      clut_chain_t2_insert
    bl      a9og_ap_prepare_t2_records
    mov     x0, x19
    adrp    x1, a9clut_t2_entries
    add     x1, x1, :lo12:a9clut_t2_entries
    add     x2, x1, #(29 * 16)
    bl      clut_orig_t2_insert
    ldp     x19, x30, [sp], #16
    ret
MAKE_CLUT_MAP_HOOK a9clut_tramp_t3_insert, clut_chain_t3_insert, clut_orig_t3_insert, a9clut_t3_entries, (4 * 16)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t4_insert, clut_chain_t4_insert, clut_orig_t4_insert, a9clut_t4_entries, (1 * 16)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t5_insert, clut_chain_t5_insert, clut_orig_t5_insert, a9clut_t5_entries, (4 * 8)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t6_insert, clut_chain_t6_insert, clut_orig_t6_insert, a9clut_t6_entries, (29 * 8)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t7_insert, clut_chain_t7_insert, clut_orig_t7_insert, a9clut_t7_entries, (4 * 8)

/* Open Gate Movie Settings -> Record Setting (0x2D..0x3C) displaced-entry gateways */
    .global a9og_orig_list
    .type a9og_orig_list, %function
a9og_orig_list:
    stp     x29, x30, [sp, #-0x50]!
    b       og_stock_list + 4

    .global a9og_orig_select_by_id
    .type a9og_orig_select_by_id, %function
a9og_orig_select_by_id:
    stp     x29, x30, [sp, #-0x40]!
    b       og_stock_select_by_id + 4

    .global a9og_orig_commit_by_id
    .type a9og_orig_commit_by_id, %function
a9og_orig_commit_by_id:
    stp     x29, x30, [sp, #-0x40]!
    b       og_stock_commit_by_id + 4

    .global a9og_orig_opt2raw
    .type a9og_orig_opt2raw, %function
a9og_orig_opt2raw:
    stp     x29, x30, [sp, #-0x40]!
    b       og_stock_opt2raw + 4

    .global a9og_orig_selected_option
    .type a9og_orig_selected_option, %function
a9og_orig_selected_option:
    stp     x29, x30, [sp, #-0x40]!
    b       og_stock_selected_option + 4

    .global a9og_orig_raw_only
    .type a9og_orig_raw_only, %function
a9og_orig_raw_only:
    stp     x29, x30, [sp, #-0x30]!
    b       og_stock_raw_only + 4

    .global a9og_orig_cb88
    .type a9og_orig_cb88, %function
a9og_orig_cb88:
    stp     x29, x30, [sp, #-0x30]!
    b       og_stock_cb88 + 4

    .global a9og_orig_is_leaf_prohibited
    .type a9og_orig_is_leaf_prohibited, %function
a9og_orig_is_leaf_prohibited:
    stp     x29, x30, [sp, #-0x20]!
    b       og_stock_is_leaf_prohibited + 4

    .global a9og_orig_is_opt_prohibited
    .type a9og_orig_is_opt_prohibited, %function
a9og_orig_is_opt_prohibited:
    stp     x29, x30, [sp, #-0x20]!
    b       og_stock_is_opt_prohibited + 4
#else
MAKE_CLUT_MAP_HOOK a9clut_tramp_t1_insert, clut_chain_t1_insert, clut_orig_t1_insert, a9clut_t1_entries, (3 * 16)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t2_insert, clut_chain_t2_insert, clut_orig_t2_insert, a9clut_t2_entries, (17 * 16)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t3_insert, clut_chain_t3_insert, clut_orig_t3_insert, a9clut_t3_entries, (4 * 16)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t4_insert, clut_chain_t4_insert, clut_orig_t4_insert, a9clut_t4_entries, (1 * 16)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t5_insert, clut_chain_t5_insert, clut_orig_t5_insert, a9clut_t5_entries, (4 * 8)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t6_insert, clut_chain_t6_insert, clut_orig_t6_insert, a9clut_t6_entries, (17 * 8)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t7_insert, clut_chain_t7_insert, clut_orig_t7_insert, a9clut_t7_entries, (4 * 8)
#endif

/* 2. Power-on / mem-resume chained trampoline (0x5459268) */
    .global a9clut_tramp_power_on
    .type a9clut_tramp_power_on, %function
a9clut_tramp_power_on:
    stp     x19, x30, [sp, #-16]!
    mov     x19, x0
    bl      clut_chain_sequence_power_on
    bl      a9clut_hook_power_on
    ldp     x19, x30, [sp], #16
    ret

/* 2b. Cold-boot snd_init_worker chained trampoline (0x5494AA8) */
    .global a9clut_tramp_snd_init
    .type a9clut_tramp_snd_init, %function
a9clut_tramp_snd_init:
    stp     x19, x30, [sp, #-16]!
    mov     x19, x0
    bl      clut_chain_snd_init_worker
    bl      a9clut_hook_power_resume
    ldp     x19, x30, [sp], #16
    ret

/* 2c. Power-off / mem-suspend trampoline (0x5459150 -> 0x031ff3c8) */
    .global a9clut_tramp_power_off
    .type a9clut_tramp_power_off, %function
a9clut_tramp_power_off:
    stp     x19, x30, [sp, #-16]!
    mov     x19, x0
    bl      a9clut_hook_power_off
    mov     x0, x19
    ldp     x19, x30, [sp], #16
    b       clut_orig_sequence_power_off

/* 3. Color pipeline, UI & lifecycle direct trampolines */
    .global a9clut_tramp_leaf_402f
    .type a9clut_tramp_leaf_402f, %function
a9clut_tramp_leaf_402f:
    b       a9clut_hook_leaf_402f

    .global a9clut_tramp_capture_cmd
    .type a9clut_tramp_capture_cmd, %function
a9clut_tramp_capture_cmd:
    b       a9clut_hook_capture_cmd

#ifndef A9CLUT_LIBRARY_ONLY
    .global a9clut_enter_still_settings
    .type a9clut_enter_still_settings, %function
a9clut_enter_still_settings:
    /* Capture the ordinary caller's carriers before any C prologue.
     * Keep the factory settings/result arguments and caller LR intact. */
    mov     x2, x21
    mov     x3, x20
    b       a9clut_enter_still_settings_from_source
    .size a9clut_enter_still_settings, .-a9clut_enter_still_settings
#endif

#if !defined(A9CLUT_LIBRARY_ONLY) && !defined(A9CLUT_NATIVE_SCALARS)
/* Both displaced calls take at most X0 and set their own return value.
 * X19 is the factory object; no addresses from the constructor stack escape. */
.macro LIVE_MODEL_HOOK name, observe, original
    .global \name
    .type \name, %function
\name:
    stp     x0, x30, [sp, #-16]!
    mov     x0, x19
    bl      \observe
    ldp     x0, x30, [sp], #16
    b       \original
.endm
LIVE_MODEL_HOOK a9clut_live_constructor, a9clut_live_begin, clut_live_model_lock
LIVE_MODEL_HOOK a9clut_live_sample, a9clut_live_ordinary, clut_live_next_table
    .global a9clut_live_dispatch
    .type a9clut_live_dispatch, %function
a9clut_live_dispatch:
    mov     x2, x19
    b       a9clut_live_send

    .global a9clut_tagged_native_call
    .type a9clut_tagged_native_call, %function
a9clut_tagged_native_call:
    stp     x2, x30, [sp,#-16]!
    mov     x3, sp
    stlr    x3, [x2]
    bl      clut_orig_live_send
    ldp     x2, x30, [sp],#16
    stlr    xzr, [x2]
    ret

    .global a9clut_live_style_wire
    .type a9clut_live_style_wire,%function
a9clut_live_style_wire:
    add     x16, sp, #0x30
    cmp     x1,x16
    b.ne    .Lsend_live_style
    ldr     x16,[sp,#8]
    adrp    x17, clut_orig_live_send
    add     x17,x17,:lo12:clut_orig_live_send
    add     x17,x17,#0x2c
    cmp     x16,x17
    b.ne    .Lsend_live_style
    add     x6, sp, #0x60
    stp     x0,x1,[sp,#-64]!
    stp     x2,x3,[sp,#16]
    stp     x4,x5,[sp,#32]
    str     x30,[sp,#48]
    bl      a9clut_tag_native_style
    ldr     x30,[sp,#48]
    ldp     x4,x5,[sp,#32]
    ldp     x2,x3,[sp,#16]
    ldp     x0,x1,[sp],#64
.Lsend_live_style:
    b       clut_exec_infra_cmd

/* Install at the factory nine-message run entry, not at its style BL.
 * The stock prologue makes a 0x60-byte frame immediately below our scope.
 * The gateway reproduces the one instruction displaced by the entry B. */
    .global a9clut_live_nine_dispatch
    .type a9clut_live_nine_dispatch, %function
a9clut_live_nine_dispatch:
    sub     sp, sp, #144
    stp     x0, x1, [sp, #64]
    stp     x2, x3, [sp, #80]
    stp     x4, x5, [sp, #96]
    stp     x6, x7, [sp, #112]
    stp     x8, x30, [sp, #128]
    mov     x1, x0
    mov     x0, sp
    bl      a9clut_live_preview_begin
    ldp     x0, x1, [sp, #64]
    ldp     x2, x3, [sp, #80]
    ldp     x4, x5, [sp, #96]
    ldp     x6, x7, [sp, #112]
    ldr     x8, [sp, #128]
    bl      .Llive_nine_gateway
    ldr     x30, [sp, #136]
    add     sp, sp, #144
    ret
    .size a9clut_live_nine_dispatch, .-a9clut_live_nine_dispatch
.Llive_nine_gateway:
    stp     x29, x30, [sp, #-0x60]!
    /* Use the existing stock-text linker anchor for the direct branch. */
    b       clut_orig_live_send + (0x032544e4 - 0x032c996c)

/* Only the specific BLs in the nine-message dispatcher use these shims.
 * Borrow its private request byte while the unchanged native leaf reads it.
 * The native leaf still owns all status writes and register return values. */
.macro LIVE_SCALAR index
    .global a9clut_live_scalar_\index
    .type a9clut_live_scalar_\index, %function
a9clut_live_scalar_\index:
    add     x16, sp, #0x40
    cmp     x0, x16
    b.ne    .Llive_scalar_stock_\@
    add     x16, sp, #0x38
    cmp     x1, x16
    b.ne    .Llive_scalar_stock_\@
    stp     x0, x1, [sp, #-96]!
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x30, [sp, #64]
    mov     x2, x0
    mov     x1, x19
    add     x0, sp, #(96 + 0x60) /* saved registers + factory frame */
    mov     w3, #\index
    bl      a9clut_live_preview_value
    mov     w16, w0
    ldp     x0, x1, [sp]
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    ldp     x8, x30, [sp, #64]
    tbnz    w16, #31, .Llive_scalar_unstack_\@
    ldrh    w17, [x0, #4]
    str     w17, [sp, #80]
    strb    w16, [x0, #4]
    .if \index == 0
    /* Force only this borrowed request through the scalar path. The native
     * table contrast branch otherwise discards the edited byte entirely. */
    strb    wzr, [x0, #5]
    .endif
    bl      clut_orig_live_send + (0x40 * (\index + 1))
    ldr     x16, [sp]
    ldr     w17, [sp, #80]
    strh    w17, [x16, #4]
    ldr     x30, [sp, #72]
    add     sp, sp, #96
    ret
.Llive_scalar_unstack_\@:
    add     sp, sp, #96
.Llive_scalar_stock_\@:
    b       clut_orig_live_send + (0x40 * (\index + 1))
    .size a9clut_live_scalar_\index, .-a9clut_live_scalar_\index
.endm
    LIVE_SCALAR 0
    LIVE_SCALAR 1
    LIVE_SCALAR 2
    LIVE_SCALAR 3
    LIVE_SCALAR 4
    LIVE_SCALAR 5
    LIVE_SCALAR 6
    LIVE_SCALAR 7

#ifdef A9PHOTO_INLINE_RESEARCH
    /* Uninstalled replacement for the BL target at the ordinary batch send.
     * X19 belongs to the packer and carries settings; X6/X7 are not inputs.
     * Tail-call preserves the packer's LR and its six original arguments. */
    .global a9photo_still_send_gate
    .type a9photo_still_send_gate, %function
a9photo_still_send_gate:
    mov     x6, x19
    b       a9photo_send_owned
    .size a9photo_still_send_gate, .-a9photo_still_send_gate
#endif

    .global a9clut_still_batch_send
    .type a9clut_still_batch_send, %function
a9clut_still_batch_send:
    /* The original six send arguments stay intact. X19 identifies the
     * settings object in this batch builder. Tail-call the factory sender
     * so it executes exactly once and its complete return value survives. */
    stp     x0, x1, [sp, #-80]!
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    str     x30, [sp, #64]
    mov     x6, x19
    mov     x7, xzr              /* factory transport has no selection sidecar */
    bl      a9clut_apply_still_send
    ldr     x30, [sp, #64]
    ldp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp], #80
    b       clut_exec_infra_cmd
#endif

    .global a9clut_tramp_c6_dispatch
    .type a9clut_tramp_c6_dispatch, %function
a9clut_tramp_c6_dispatch:
    b       a9clut_hook_c6_dispatch

    .global a9clut_tramp_c7_dispatch
    .type a9clut_tramp_c7_dispatch, %function
a9clut_tramp_c7_dispatch:
    b       a9clut_hook_c7_dispatch

    .global a9clut_tramp_c6_pres
    .type a9clut_tramp_c6_pres, %function
a9clut_tramp_c6_pres:
    b       a9clut_hook_c6_pres_update

    .global a9clut_tramp_c7_pres
    .type a9clut_tramp_c7_pres, %function
a9clut_tramp_c7_pres:
    b       a9clut_hook_c7_pres_update

    .global a9clut_tramp_pcm_event
    .type a9clut_tramp_pcm_event, %function
a9clut_tramp_pcm_event:
    b       a9clut_hook_pcm_process_event

/* 4. Freestanding 8-byte aligned memcpy/memset/memmove/memcmp (zero GOT slots) */
    .global memcpy
    .hidden memcpy
    .type memcpy, %function
memcpy:
    mov     x3, x0
    cmp     x2, #8
    b.lo    1f
    orr     x4, x3, x1
    tst     x4, #7
    b.ne    1f
0:
    ldr     x4, [x1], #8
    str     x4, [x3], #8
    sub     x2, x2, #8
    cmp     x2, #8
    b.hs    0b
1:
    cbz     x2, 2f
3:
    ldrb    w4, [x1], #1
    strb    w4, [x3], #1
    subs    x2, x2, #1
    b.ne    3b
2:
    ret

    .global memset
    .hidden memset
    .type memset, %function
memset:
    mov     x3, x0
    and     x1, x1, #0xff
    orr     x1, x1, x1, lsl #8
    orr     x1, x1, x1, lsl #16
    orr     x1, x1, x1, lsl #32
    cmp     x2, #8
    b.lo    1f
    tst     x3, #7
    b.ne    1f
0:
    str     x1, [x3], #8
    sub     x2, x2, #8
    cmp     x2, #8
    b.hs    0b
1:
    cbz     x2, 2f
3:
    strb    w1, [x3], #1
    subs    x2, x2, #1
    b.ne    3b
2:
    ret

    .global memmove
    .hidden memmove
    .type memmove, %function
memmove:
    mov     x3, x0
    cbz     x2, 3f
    cmp     x0, x1
    b.hi    2f
1:
    ldrb    w4, [x1], #1
    strb    w4, [x3], #1
    subs    x2, x2, #1
    b.ne    1b
    ret
2:
    add     x1, x1, x2
    add     x3, x3, x2
4:
    ldrb    w4, [x1, #-1]!
    strb    w4, [x3, #-1]!
    subs    x2, x2, #1
    b.ne    4b
3:
    ret

    .global memcmp
    .hidden memcmp
    .type memcmp, %function
memcmp:
    cbz     x2, 2f
1:
    ldrb    w3, [x0], #1
    ldrb    w4, [x1], #1
    subs    w3, w3, w4
    b.ne    3f
    subs    x2, x2, #1
    b.ne    1b
2:
    mov     w0, #0
    ret
3:
    mov     w0, w3
    ret
