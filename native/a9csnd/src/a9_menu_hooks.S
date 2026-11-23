    .section .text.trampolines, "ax", %progbits
    .align 4

/* --- 0. Runtime ASLR slide helper (a9_get_aslr_base == BASE + 0x09580000) --- */
    .global a9_get_aslr_base
    .type a9_get_aslr_base, %function
a9_get_aslr_base:
    adr  x0, a9_get_aslr_base
    movz x1, #0x0958, lsl #16
    sub  x0, x0, x1
    ret

/* --- 1. Startup std::map T1..T7 insertion hooks (called at 0x17d36a0..0x17d3840) --- */
.macro MAKE_MAP_HOOK name, orig_fn, table_sym, table_bytes
    .global \name
    .type \name, %function
\name:
    stp x19, x30, [sp, #-16]!
    mov x19, x0
    bl  \orig_fn
    mov x0, x19
    adrp x1, \table_sym
    add  x1, x1, :lo12:\table_sym
    add  x2, x1, #\table_bytes
    bl  \orig_fn
    ldp x19, x30, [sp], #16
    ret
.endm

MAKE_MAP_HOOK a9_tramp_t1_insert, csnd_orig_t1_insert, a9_csnd_t1_entries, (4 * 16)
MAKE_MAP_HOOK a9_tramp_t2_insert, csnd_orig_t2_insert, a9_csnd_t2_entries, (8 * 16)
MAKE_MAP_HOOK a9_tramp_t3_insert, csnd_orig_t3_insert, a9_csnd_t3_entries, (5 * 16)
MAKE_MAP_HOOK a9_tramp_t4_insert, csnd_orig_t4_insert, a9_csnd_t4_entries, (1 * 16)
MAKE_MAP_HOOK a9_tramp_t5_insert, csnd_orig_t5_insert, a9_csnd_t5_entries, (5 * 8)
MAKE_MAP_HOOK a9_tramp_t6_insert, csnd_orig_t6_insert, a9_csnd_t6_entries, (8 * 8)
MAKE_MAP_HOOK a9_tramp_t7_insert, csnd_orig_t7_insert, a9_csnd_t7_entries, (5 * 8)

/* --- 2. scr7001_1005 (0x2d3 5-option selector) cursor-hover preview hooks --- */
    .global a9_tramp_1005_cursor
    .type a9_tramp_1005_cursor, %function
a9_tramp_1005_cursor:
    stp x19, x30, [sp, #-16]!
    mov x19, x0
    bl  csnd_orig_1005_cursor_update
    mov x0, x19
    bl  a9_hook_setting_cursor_moved
    ldp x19, x30, [sp], #16
    ret

    .global a9_tramp_1005_touch
    .type a9_tramp_1005_touch, %function
a9_tramp_1005_touch:
    stp x19, x20, [sp, #-32]!
    str x30, [sp, #16]
    mov x19, x0
    mov x20, x1
    bl  csnd_orig_1005_touch
    stp x0, xzr, [sp, #-16]!
    mov x0, x19
    mov x1, x20
    bl  a9_hook_setting_touch_row
    ldp x0, xzr, [sp], #16
    ldr x30, [sp, #16]
    ldp x19, x20, [sp], #32
    ret

    .global a9_tramp_1005_cancel
    .type a9_tramp_1005_cancel, %function
a9_tramp_1005_cancel:
    stp x19, x20, [sp, #-32]!
    str x30, [sp, #16]
    mov x19, x0
    mov x20, x1
    bl  a9_hook_setting_exit
    mov x0, x19
    mov x1, x20
    ldr x30, [sp, #16]
    ldp x19, x20, [sp], #32
    b   csnd_orig_1005_cancel

    .global a9_tramp_1005_exit
    .type a9_tramp_1005_exit, %function
a9_tramp_1005_exit:
    stp x19, x20, [sp, #-32]!
    str x30, [sp, #16]
    mov x19, x0
    mov x20, x1
    bl  a9_hook_setting_exit
    mov x0, x19
    mov x1, x20
    ldr x30, [sp, #16]
    ldp x19, x20, [sp], #32
    b   csnd_orig_1005_exit

/* --- 3. scr7246 controller factory & destructor lifetime hooks --- */
.macro MAKE_CTOR_HOOK name, orig_ctor, scene_id
    .global \name
    .type \name, %function
\name:
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    bl  \orig_ctor
    str x0, [sp, #16]
    mov w1, #\scene_id
    bl  a9_hook_ctrl_after_construct
    ldr x0, [sp, #16]
    ldp x29, x30, [sp], #32
    ret
.endm

.macro MAKE_DTOR_HOOK name, orig_dtor
    .global \name
    .type \name, %function
\name:
    stp x19, x30, [sp, #-16]!
    mov x19, x0
    bl  a9_hook_ctrl_before_destroy
    mov x0, x19
    ldp x19, x30, [sp], #16
    b   \orig_dtor
.endm

MAKE_CTOR_HOOK a9_tramp_card_ctor,    csnd_orig_card_ctor,    0x145
MAKE_CTOR_HOOK a9_tramp_action_ctor,  csnd_orig_action_ctor,  0x147
MAKE_CTOR_HOOK a9_tramp_file_ctor,    csnd_orig_file_ctor,    0x154
MAKE_CTOR_HOOK a9_tramp_list_ctor,    csnd_orig_list_ctor,    0x156
MAKE_CTOR_HOOK a9_tramp_confirm_ctor, csnd_orig_confirm_ctor, 0x15d
MAKE_CTOR_HOOK a9_tramp_delall_ctor,  csnd_orig_delall_ctor,  0x161
MAKE_CTOR_HOOK a9_tramp_wait_ctor,    csnd_orig_wait_ctor,    0x298
MAKE_CTOR_HOOK a9_tramp_dwait_ctor,   csnd_orig_dwait_ctor,   0x29a

MAKE_DTOR_HOOK a9_tramp_card_dtor,       csnd_orig_card_dtor
MAKE_DTOR_HOOK a9_tramp_card_dtor_del,   csnd_orig_card_dtor_del
MAKE_DTOR_HOOK a9_tramp_action_dtor,     csnd_orig_action_dtor
MAKE_DTOR_HOOK a9_tramp_action_dtor_del, csnd_orig_action_dtor_del
MAKE_DTOR_HOOK a9_tramp_file_dtor,       csnd_orig_file_dtor
MAKE_DTOR_HOOK a9_tramp_file_dtor_del,   csnd_orig_file_dtor_del
MAKE_DTOR_HOOK a9_tramp_list_dtor,       csnd_orig_list_dtor
MAKE_DTOR_HOOK a9_tramp_list_dtor_del,   csnd_orig_list_dtor_del
MAKE_DTOR_HOOK a9_tramp_confirm_dtor,    csnd_orig_confirm_dtor
MAKE_DTOR_HOOK a9_tramp_confirm_dtor_del,csnd_orig_confirm_dtor_del
MAKE_DTOR_HOOK a9_tramp_delall_dtor,     csnd_orig_delall_dtor
MAKE_DTOR_HOOK a9_tramp_delall_dtor_del, csnd_orig_delall_dtor_del
MAKE_DTOR_HOOK a9_tramp_wait_dtor,       csnd_orig_wait_dtor
MAKE_DTOR_HOOK a9_tramp_wait_dtor_del,   csnd_orig_wait_dtor_del
MAKE_DTOR_HOOK a9_tramp_dwait_dtor,      csnd_orig_dwait_dtor
MAKE_DTOR_HOOK a9_tramp_dwait_dtor_del,  csnd_orig_dwait_dtor_del
