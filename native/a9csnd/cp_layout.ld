SECTIONS {
    . = 0x00d006a4;
    .text : {
        *(.text*)
    }
    /DISCARD/ : {
        *(.ARM*)
        *(.comment*)
        *(.note*)
    }
}

RB_SET_ADDR       = 0x018bbda4;
RB_LIST_HEAD      = 0x018bbeb8;
FN_RB_ADD         = 0x00855dac;
FN_RB_REM         = 0x00855e64;
FN_LOAD_AP_SND    = 0x002b725c;
FN_APP_START_TAIL = 0x002b7050;
FN_APP_START      = 0x002b7048;
FN_PIN_START_TAIL = 0x002b7b80;
