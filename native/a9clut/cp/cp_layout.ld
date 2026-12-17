/* Sony A9M3 (4.00) CP Custom LUT Linker Script (ARMv7-A / Thumb-2)
 * Zero overlap with a9csnd CP hooks (0x00D006A4..0x00D02724).
 */
MEMORY {
    SLACK    (rx)  : ORIGIN = 0x00108F20, LENGTH = 0x000000E0 /* 224 B boot-stub RX slack (0x108000..0x108FFF) */
    CLUT_RW  (rwx) : ORIGIN = 0x0010A000, LENGTH = 0x00007FC0 /* 32 KiB - 64 B RW mapped at boot, retained by SOLID */
    PILOT_ST (rw)  : ORIGIN = 0x00111FC0, LENGTH = 0x00000040 /* 64 B pinned CP UIPC v4 status cache line */
    CLUT_RX  (rx)  : ORIGIN = 0x00112000, LENGTH = 0x00016000 /* 88 KiB RX mapped at boot, retained by SOLID */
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
    } > CLUT_RX

    .data : {
        *(.data*)
    } > CLUT_RW

    .bss (NOLOAD) : {
        __a9clut_bss_start = .;
        *(.bss*)
        *(COMMON)
        __a9clut_bss_end = .;
    } > CLUT_RW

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
