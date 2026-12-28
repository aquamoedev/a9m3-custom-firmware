/* Sony A9M3 (4.00) CP Custom LUT + Open Gate Linker Script (ARMv7-A / Thumb-2)
 * Zero overlap with a9csnd cave (0x00D006A4..0x00D02724) and C30 Lens Unlock
 * RX page (LENS_RX: 0x00119000..0x0011A000).
 *
 * Non-OG builds place all a9clut code/rodata strictly in CLUT_RX_LO
 * [0x00112000..0x00119000) (ends 0x00118888, 1912 B spare) and data/bss in
 * CLUT_RW [0x0010A000..0x00111E88).
 *
 * Combined OG + Lens Unlock builds keep:
 *   - CLUT_RX_LO [0x00112000, 0x00119000): a9clut core (identical addresses)
 *   - LENS_RX    [0x00119000, 0x0011A000): 4 KiB reserved zero for C30 Lens Unlock
 *   - CLUT_RX_HI [0x0011A000, 0x00126F00): 46 OG Thumb-2 stubs + 42 shadow tables
 *   - OG_CTL_RX  [0x00126F00, 0x00128000): compiled og_engine.c + og_gates.S
 *   - OG_RW      [0x00111E88, 0x00111FC0): g_a9og_cp (64 B) + g_a9og_ob (96 B)
 *   - PILOT_ST   [0x00111FC0, 0x00112000): 64 B pinned CP UIPC v4 status line
 */
MEMORY {
    SLACK      (rx)  : ORIGIN = 0x00108F20, LENGTH = 0x000000E0
    CLUT_RW    (rwx) : ORIGIN = 0x0010A000, LENGTH = 0x00007E88
    OG_RW      (rwx) : ORIGIN = 0x00111E88, LENGTH = 0x00000138
    PILOT_ST   (rw)  : ORIGIN = 0x00111FC0, LENGTH = 0x00000040
    CLUT_RX_LO (rx)  : ORIGIN = 0x00112000, LENGTH = 0x00007000
    LENS_RX    (rx)  : ORIGIN = 0x00119000, LENGTH = 0x00001000
    CLUT_RX_HI (rx)  : ORIGIN = 0x0011A000, LENGTH = 0x0000CF00
    OG_CTL_RX  (rx)  : ORIGIN = 0x00126F00, LENGTH = 0x00001100
}

/* Keep the ordinary-EVF data interface in the research component. Callers
 * must distinguish an observed ready write from actual slot publication. */
EXTERN(a9evf_begin a9evf_observe a9evf_after_rebuild a9evf_after_copy a9evf_finish)
EXTERN(a9clut_prepare_live_grid)
EXTERN(a9evf_runtime_gate)
EXTERN(a9clut_gate_live_style)
SECTIONS {
    .slack : {
        KEEP(*(.slack*))
    } > SLACK

    .text : {
        KEEP(*(.text.gates))
        *(.text*)
        *(.rodata*)
    } > CLUT_RX_LO

    .og_ctl_rx : ALIGN(4) {
        KEEP(*(.og_ctl.gates*))
        KEEP(*(.og_ctl.text*))
        *(.og_ctl.rodata*)
    } > OG_CTL_RX

    .data : {
        *(.data*)
    } > CLUT_RW

    .bss (NOLOAD) : {
        __a9clut_bss_start = .;
        *(.bss*)
        *(COMMON)
        __a9clut_bss_end = .;
    } > CLUT_RW

    .og_rw (NOLOAD) : {
        __a9og_bss_start = .;
        KEEP(*(.og_state*))
        KEEP(*(.og_ob_state*))
        __a9og_bss_end = .;
    } > OG_RW

    .pilot_status (NOLOAD) : {
        KEEP(*(.pilot_status*))
    } > PILOT_ST

    /DISCARD/ : {
        *(.ARM.exidx*)
        *(.ARM.extab*)
        *(.comment)
        *(.note*)
        *(.eh_frame*)
    }
}
