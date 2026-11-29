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

MAKE_CLUT_MAP_HOOK a9clut_tramp_t1_insert, clut_chain_t1_insert, clut_orig_t1_insert, a9clut_t1_entries, (3 * 16)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t2_insert, clut_chain_t2_insert, clut_orig_t2_insert, a9clut_t2_entries, (17 * 16)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t3_insert, clut_chain_t3_insert, clut_orig_t3_insert, a9clut_t3_entries, (4 * 16)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t4_insert, clut_chain_t4_insert, clut_orig_t4_insert, a9clut_t4_entries, (1 * 16)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t5_insert, clut_chain_t5_insert, clut_orig_t5_insert, a9clut_t5_entries, (4 * 8)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t6_insert, clut_chain_t6_insert, clut_orig_t6_insert, a9clut_t6_entries, (17 * 8)
MAKE_CLUT_MAP_HOOK a9clut_tramp_t7_insert, clut_chain_t7_insert, clut_orig_t7_insert, a9clut_t7_entries, (4 * 8)

/* 2. Power-on / mem-resume chained trampoline (0x5459268) */
    .global a9clut_tramp_power_on
    .type a9clut_tramp_power_on, %function
a9clut_tramp_power_on:
    stp     x19, x30, [sp, #-16]!
    mov     x19, x0
    bl      clut_chain_sequence_power_on
    bl      a9clut_hook_power_resume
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
