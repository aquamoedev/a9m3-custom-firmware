    .syntax unified
    .arch armv7-a
    .thumb
    .section .text.cp_hooks, "ax", %progbits
    .align 2

/* Placed in cpapp-b.bin .text zero cave @ VA 0x00d006a4 (file offset 0x00bf86a4).
 * Symbols RB_SET_ADDR .. FN_PIN_START_TAIL are defined in cp_layout.ld.
 * Overwritten 8-byte prologues:
 *   0x2b7048 (APP Start): f0b5 03af 2de9 000f -> b.w cp_app_hook; resume @ 0x2b7050
 *   0x2b7b78 (PIN Play):  f0b5 03af 2de9 000f -> b.w cp_pin_hook; resume @ 0x2b7b80
 */

.equ CUSTOM_APP_KIND, 14

/* Helper: check if key r0 is in RB list (0x018bbeb8). Returns r0=1 if found, 0 if not.
 * Clobbers r1, r2, r3. */
    .thumb_func
rb_has_key:
    movw r1, #:lower16:RB_LIST_HEAD
    movt r1, #:upper16:RB_LIST_HEAD
    ldr  r2, [r1]
1:
    cmp  r2, r1
    beq  2f
    ldr  r3, [r2, #8]
    cmp  r3, r0
    beq  3f
    ldr  r2, [r2]
    b    1b
2:
    movs r0, #0
    bx   lr
3:
    movs r0, #1
    bx   lr

    .global cp_app_hook
    .type cp_app_hook, %function
    .thumb_func
cp_app_hook:
    cmp  r1, #0xFE
    beq  app_enable_custom
    cmp  r1, #0xFD
    beq  app_disable_custom
    /* Normal APP sound: run overwritten 8 bytes and resume at 0x2b7050 */
    push {r4, r5, r6, r7, lr}
    add  r7, sp, #0xc
    push.w {r8, sb, sl, fp}
    b.w  FN_APP_START_TAIL

app_enable_custom:
    push {r4, lr}
    movw r4, #:lower16:RB_SET_ADDR
    movt r4, #:upper16:RB_SET_ADDR
    /* Remove CUSTOM_APP_KIND (14) from RB set so next play/shutter fetches shared_cp from AP */
1:
    movs r0, #CUSTOM_APP_KIND
    bl   rb_has_key
    cbz  r0, 2f
    mov  r0, r4
    movs r1, #CUSTOM_APP_KIND
    bl   FN_RB_REM
    b    1b
2:
    /* Ensure sentinel 0xFE is in RB set */
    movs r0, #0xFE
    bl   rb_has_key
    cbnz r0, 3f
    mov  r0, r4
    movs r1, #0xFE
    bl   FN_RB_ADD
3:
    movs r0, #1
    pop  {r4, pc}

app_disable_custom:
    push {r4, lr}
    movw r4, #:lower16:RB_SET_ADDR
    movt r4, #:upper16:RB_SET_ADDR
1:
    movs r0, #0xFE
    bl   rb_has_key
    cbz  r0, 2f
    mov  r0, r4
    movs r1, #0xFE
    bl   FN_RB_REM
    b    1b
2:
    movs r0, #CUSTOM_APP_KIND
    bl   rb_has_key
    cbz  r0, 3f
    mov  r0, r4
    movs r1, #CUSTOM_APP_KIND
    bl   FN_RB_REM
    b    2b
3:
    movs r0, #1
    pop  {r4, pc}

    .global cp_pin_hook
    .type cp_pin_hook, %function
    .thumb_func
cp_pin_hook:
    /* Shutter kinds in beeplist.txt: 1, 2, 3, 7, 8, 9, 17(0x11), 18(0x12) */
    cmp  r0, #1
    beq  1f
    cmp  r0, #2
    beq  1f
    cmp  r0, #3
    beq  1f
    cmp  r0, #7
    beq  1f
    cmp  r0, #8
    beq  1f
    cmp  r0, #9
    beq  1f
    cmp  r0, #17
    beq  1f
    cmp  r0, #18
    bne  pin_orig
1:
    push {r0, r1, r2, r3, lr}
    movs r0, #0xFE
    bl   rb_has_key
    cmp  r0, #0
    bne  pin_custom_active
    pop  {r0, r1, r2, r3, lr}
pin_orig:
    push {r4, r5, r6, r7, lr}
    add  r7, sp, #0xc
    push.w {r8, sb, sl, fp}
    b.w  FN_PIN_START_TAIL

pin_custom_active:
    pop  {r0, r1, r2, r3, lr}
    cbz  r2, pin_stop_noop
    push {r4, r5, lr}
    sub  sp, #12
    str  r2, [sp, #0]
    str  r3, [sp, #4]
    movs r0, #CUSTOM_APP_KIND
    bl   rb_has_key
    mov  r5, r0
    movs r0, #0
    movs r1, #CUSTOM_APP_KIND
    movs r2, #0
    add  r3, sp, #8
    bl   FN_APP_START
    mov  r4, r0
    cbz  r5, 1f
    /* Already in RB set before call: drop extra refcount so it stays 1 */
    movw r0, #:lower16:RB_SET_ADDR
    movt r0, #:upper16:RB_SET_ADDR
    movs r1, #CUSTOM_APP_KIND
    bl   FN_RB_REM
1:
    mov  r0, r4
    add  sp, #12
    pop  {r4, r5, pc}

pin_stop_noop:
    movs r0, #1
    bx   lr
