MEMORY {
    csnd_rx (rx) : ORIGIN = 0x09580000, LENGTH = 64K
    csnd_rw (rw) : ORIGIN = 0x095A0000, LENGTH = 256K
}

SECTIONS {
    . = 0x09580000;
    .text : {
        KEEP(*(.text.trampolines))
        *(.text*)
    } > csnd_rx

    .rodata : ALIGN(16) {
        *(.rodata*)
    } > csnd_rx

    . = 0x095A0000;
    .csnd_rw : ALIGN(16) {
        KEEP(*(.csnd_rw))
    } > csnd_rw

    .data.rel.ro : ALIGN(16) {
        *(.data.rel.ro*)
    } > csnd_rw

    .got : ALIGN(16) {
        *(.got*)
    } > csnd_rw

    .data : ALIGN(16) {
        *(.data*)
    } > csnd_rw

    .bss (NOLOAD) : ALIGN(16) {
        *(.bss*)
        *(COMMON)
    } > csnd_rw

    /DISCARD/ : {
        *(.comment*)
        *(.note*)
        *(.eh_frame*)
    }
}

/* --- Verified ILCE-9M3 4.00 appFw.so symbols --- */
csnd_malloc                  = 0x017bb250;
csnd_free                    = 0x017bd4b0;
csnd_usleep                  = 0x017bc730;
csnd_pthread_self            = 0x017be190;
csnd_native_sized_delete     = 0x017bc900;
csnd_find_first              = 0x034559f4;
csnd_find_next               = 0x03455a24;
csnd_fsys_open               = 0x0345594c;
csnd_fsys_read               = 0x03455980;
csnd_fsys_close              = 0x0345596c;

csnd_snd_allocate            = 0x03346eac;
csnd_snd_release             = 0x03347094;
csnd_snd_transfer            = 0x033075a4;
csnd_snd_register            = 0x032c437c;
csnd_snd_play_ctl            = 0x032c4bbc;
csnd_orig_snd_init_worker    = 0x02f225b8;
csnd_orig_sequence_power_on  = 0x032013e4;
csnd_orig_sequence_set_audio = 0x0324f514;

csnd_orig_t1_insert          = 0x01d4a0ec;
csnd_orig_t2_insert          = 0x01d4a340;
csnd_orig_t3_insert          = 0x01d4a594;
csnd_orig_t4_insert          = 0x01d4a7e8;
csnd_orig_t5_insert          = 0x01d4aa3c;
csnd_orig_t6_insert          = 0x01d4ac90;
csnd_orig_t7_insert          = 0x01d4aee4;

csnd_original_menu_route     = 0x0223d86c;
csnd_native_menu_mid         = 0x0284dadc;
csnd_native_media_get        = 0x02848fe4;
csnd_native_manager_get      = 0x02fd18f4;
csnd_native_controller_state = 0x01bc8854;
csnd_native_controller_set_state = 0x01bcb340;
csnd_native_text_item        = 0x02186928;
csnd_native_dialog_widget    = 0x01bd7134;
csnd_native_focus_widget     = 0x01bf7af0;
csnd_native_assign_text      = 0x0193ef88;
csnd_native_init_text_slot   = 0x01916fd4;
csnd_native_presenter_slots  = 0x07358da0;
csnd_native_controller_arena = 0x07358dc8;

csnd_1005_get_leaf           = 0x02240088;
csnd_1005_get_opt            = 0x022400a0;
csnd_orig_1005_cursor_update = 0x022412b0;
csnd_orig_1005_touch         = 0x02241f2c;
csnd_orig_1005_cancel        = 0x02240704;
csnd_orig_1005_exit          = 0x02240f54;

csnd_native_base_construct   = 0x02f01250;
csnd_native_base_destroy     = 0x02effd20;
csnd_native_sequence_rtti    = 0x0544fbb8;
csnd_native_empty_cancel     = 0x02effa18;
csnd_native_empty_finish     = 0x02effa1c;
csnd_native_register         = 0x0307e230;

csnd_orig_card_ctor          = 0x01db3020;
csnd_orig_action_ctor        = 0x01db3378;
csnd_orig_file_ctor          = 0x01db492c;
csnd_orig_list_ctor          = 0x01db4c84;
csnd_orig_confirm_ctor       = 0x01db5838;
csnd_orig_delall_ctor        = 0x01db5ee8;
csnd_orig_wait_ctor          = 0x01dd7100;
csnd_orig_dwait_ctor         = 0x01dd7458;

csnd_orig_card_dtor          = 0x023e5640;
csnd_orig_card_dtor_del      = 0x023e5678;
csnd_orig_file_dtor          = 0x023e6880;
csnd_orig_file_dtor_del      = 0x023e68b8;
csnd_orig_confirm_dtor       = 0x023e75c8;
csnd_orig_confirm_dtor_del   = 0x023e7600;
csnd_orig_wait_dtor          = 0x023e8790;
csnd_orig_wait_dtor_del      = 0x023e87c8;
csnd_orig_list_dtor          = 0x023e9898;
csnd_orig_list_dtor_del      = 0x023e98d0;
csnd_orig_delall_dtor        = 0x023ea59c;
csnd_orig_delall_dtor_del    = 0x023ea5d4;
csnd_orig_dwait_dtor         = 0x023ea9fc;
csnd_orig_dwait_dtor_del     = 0x023eaa34;
csnd_orig_action_dtor        = 0x023eb934;
csnd_orig_action_dtor_del    = 0x023eb96c;

csnd_0008_selected_row       = 0x0286c8ec;
csnd_0004_selected_row       = 0x023e5aa8;
csnd_0004_file_count1        = 0x028805a4;
csnd_0004_file_count2        = 0x02874d88;
csnd_0004_view_mode          = 0x0288057c;

csnd_original_slot_list_confirm   = 0x023e92a0;
csnd_original_slot_list_cancel    = 0x023e8f58;
csnd_original_slot_list_up        = 0x023e96fc;
csnd_original_slot_list_down      = 0x023e97c8;
csnd_original_slot_list_touch0    = 0x023e90cc;
csnd_original_slot_list_touch1    = 0x023e91ac;
csnd_original_slot_action_confirm = 0x023eb2ec;
csnd_original_slot_action_cancel  = 0x023eaf7c;
csnd_original_card_confirm        = 0x023e542c;
csnd_original_card_cancel         = 0x023e5614;
csnd_original_file_confirm        = 0x023e66e0;
csnd_original_file_cancel         = 0x023e5d00;
csnd_original_file_menu           = 0x01b70724;
csnd_original_file_home           = 0x01b706f8;
csnd_original_file_close_all      = 0x01b706c8;
csnd_original_confirm_ok          = 0x023e7200;
csnd_original_confirm_cancel      = 0x023e73d0;
csnd_original_wait_tick           = 0x023e8230;
csnd_original_delall_ok           = 0x023ea40c;
csnd_original_delall_cancel       = 0x01b853cc;
csnd_original_delall_wait_tick    = 0x023ea98c;

csnd_original_slot_list_pres_update   = 0x023ea13c;
csnd_original_file_pres_update        = 0x023e6b78;
csnd_original_slot_action_pres_update = 0x023eb998;
csnd_original_confirm_pres_update     = 0x023e762c;
csnd_original_delall_pres_update      = 0x023ea5fc;
csnd_original_file_pres_snapshot      = 0x020bec50;

csnd_orig_list_aux0  = 0x023e8f90;
csnd_orig_list_aux1  = 0x023e9014;
csnd_orig_act_aux0   = 0x023ead20;
csnd_orig_act_aux1   = 0x023eada4;
csnd_orig_file_aux0  = 0x023e623c;
csnd_orig_file_aux1  = 0x023e5df0;
csnd_orig_file_aux2  = 0x023e5eb0;
csnd_orig_file_aux3  = 0x023e5f30;
csnd_orig_conf_aux0  = 0x023e7408;
csnd_orig_conf_aux1  = 0x023e74c8;
csnd_orig_conf_aux2  = 0x023e7548;
csnd_orig_wait_aux0  = 0x023e7ef0;
csnd_orig_wait_aux1  = 0x023e7fb0;
csnd_orig_wait_aux2  = 0x023e8030;
csnd_orig_wait_aux3  = 0x023e7dac;
csnd_orig_wait_aux4  = 0x023e7e30;
csnd_orig_wait_aux5  = 0x023e8558;
csnd_orig_wait_aux6  = 0x023e80b0;
