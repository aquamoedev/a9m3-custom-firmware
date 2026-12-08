/* ============================================================================
 * Sony A9M3 (4.00) CP Boot MMU Wrappers (ARMv7-A ARM mode, placed in boot-stub
 * RX slack 0x00108F20..0x00108FFF so both pre-MMU DRAM and XIP boots reach it).
 *
 * Verified against real stock cpapp-b.bin (0x108398..0x1089FC) & SOLID RTOS
 * (loc_6679D8 / sub_670A08 / 0x0115110C):
 * - 0x001086D0: `bl 0x108768` (last stock MMU map_region BEFORE 0x108708 freezes
 *   L2 count [0x108d9c] into SOLID boot info and 0x108728 enables MMU+caches!).
 *   Patched to `bl a9clut_pre_mmu_map`: runs displaced 0x108768(r0..r3), maps
 *   CLUT_RW (0x0010A000, 32 KiB, PA=0x0010A000, flags=0xC), checks XIP mode
 *   byte [0x03E42000] (identical to stock 0x1089E4), and maps CLUT_RX
 *   (0x00112000, 88 KiB, PA=0x00112000 if DRAM else 0xD020A000 if XIP,
 *   flags=0xF) with MMU OFF so Core 0 & secondary cores share clean L1/L2.
 * - Paired with SOLID RTOS MMU retention patches in build_a9m3_combined.py:
 *   0x00670AAC/0x00670AC0 unmap [0, 0x0010A000) instead of [0, 0x00128000),
 *   and 0x0115114C shrinks BOOT entry from 0x20000 to 0x2000 so SOLID does
 *   not remap CLUT_RX as XN=1!
 * - 0x00108758: `ldr r0, [r4]; blx r0` (MMU & caches now ON, 0x013B94A8 mapped!).
 *   Patched to `bl a9clut_post_mmu_init`: calls Thumb-2 a9clut_cp_boot_init()
 *   to copy 52 stock Gamma pointer rows into CLUT_RW, executes displaced
 *   `ldr r0, [r4]`, and returns to 0x10875C (`blx r0` -> SOLID RTOS entry).
 * ============================================================================ */

    .section .slack.boot, "ax", %progbits
    .arm
    .syntax unified
    .align 2

    .global a9clut_pre_mmu_map
    .type a9clut_pre_mmu_map, %function
a9clut_pre_mmu_map:
    push    {r4, lr}

    /* 0. Execute displaced stock map_region(r0, r1, r2, r3) */
    movw    r12, #0x8768
    movt    r12, #0x0010
    blx     r12

    /* 1. Map CLUT_RW: va=0x0010A000, size=0x8000, pa=0x0010A000, flags=0xC */
    movw    r0, #0xA000
    movt    r0, #0x0010
    movw    r1, #0x8000
    mov     r2, r0
    mov     r3, #0x0C
    movw    r12, #0x8768
    movt    r12, #0x0010
    blx     r12

    /* 2. Map CLUT_RX: va=0x00112000, size=0x16000, flags=0xF.
     * Match stock 0x1089E4 XIP check: PA=0x00112000 if [0x03E42000]==0,
     * else OSPI-NOR XIP PA=0xD020A000 (= 0xD0200000 + 0xA000). */
    movw    r2, #0x2000
    movt    r2, #0x03E4
    ldrb    r2, [r2]
    cmp     r2, #0
    movw    r0, #0x2000
    movt    r0, #0x0011
    movw    r1, #0x6000
    movt    r1, #0x0001
    moveq   r2, r0
    movwne  r2, #0xA000
    movtne  r2, #0xD020
    mov     r3, #0x0F
    movw    r12, #0x8768
    movt    r12, #0x0010
    blx     r12

    pop     {r4, pc}

    .global a9clut_post_mmu_init
    .type a9clut_post_mmu_init, %function
a9clut_post_mmu_init:
    push    {r1-r4, r12, lr}
    /* This call was inserted at a load, so preserve the caller's exact SP. */
    mov     r4, sp
    bic     sp, sp, #7

    /* Call Thumb-2 C boot initializer a9clut_cp_boot_init() with MMU ON */
    ldr     r12, =a9clut_cp_boot_init
    blx     r12

    /* Restore registers, execute displaced `ldr r0, [r4]`, return to 0x10875C */
    mov     sp, r4
    pop     {r1-r4, r12, lr}
    ldr     r0, [r4]
    bx      lr
    .pool
