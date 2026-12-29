/* Sony A9M3 (4.00) AP Custom LUT Linker Script (AArch64 PIE)
 * Sits directly above a9csnd (0x09580000..0x095B0000) with ZERO overlap.
 * In combined builds, a9csnd_chain.ld is passed first to override PROVIDE()
 * chain targets with exact a9csnd entrypoints; standalone builds fall back to stock.
 */
/* GC roots: keep all AP hooks, trampolines, tables & backend entrypoints */
EXTERN(
    a9clut_get_aslr_base
    a9clut_ap_get_state
    a9clut_ap_backend_init
    a9clut_ap_ipc_ping
    a9clut_ap_ipc_upload
    a9clut_ap_ipc_off
    a9clut_worker_submit
    a9clut_library_poll
    a9clut_ap_get_snapshot
    a9clut_ap_get_candidates
    a9clut_hook_leaf_402f
    a9clut_hook_capture_cmd
    a9clut_hook_power_resume
    a9clut_hook_power_on
    a9clut_hook_power_off
    a9clut_hook_power_quiesce
    a9clut_tramp_t1_insert
    a9clut_tramp_t2_insert
    a9clut_tramp_t3_insert
    a9clut_tramp_t4_insert
    a9clut_tramp_t5_insert
    a9clut_tramp_t6_insert
    a9clut_tramp_t7_insert
    a9clut_tramp_power_on
    a9clut_tramp_power_off
    a9clut_tramp_snd_init
    a9clut_tramp_leaf_402f
    a9clut_tramp_capture_cmd
    a9clut_tramp_c6_dispatch
    a9clut_tramp_c7_dispatch
    a9clut_tramp_c6_pres
    a9clut_tramp_c7_pres
    a9clut_tramp_pcm_event
    a9clut_ui_get_state
    a9clut_ui_cl_is_active
    a9clut_ui_scr7246_is_active
    a9clut_ui_open_selector
    a9clut_ui_enter_detail
    a9clut_ui_close_selector
    a9clut_ui_detail_hitbox_visible
    a9clut_hook_c6_dispatch
    a9clut_hook_import_wait_dispatch
    a9clut_hook_delete_wait_dispatch
    a9clut_hook_c7_dispatch
    a9clut_hook_c6_pres_update
    a9clut_hook_c7_pres_update
    a9clut_c7_option_raw
    a9clut_strength_ruler_render
    a9clut_strength_gauge_destroy
    a9clut_hook_menu_route
    a9clut_hook_pcm_process_event
    a9clut_hook_slot_list_pres_update
    a9clut_hook_slot_list_up
    a9clut_hook_slot_list_down
    a9clut_hook_slot_list_touch0
    a9clut_hook_slot_list_touch1
    a9clut_hook_slot_list_confirm
    a9clut_hook_slot_list_cancel
    a9clut_hook_slot_action_confirm
    a9clut_hook_slot_action_cancel
    a9clut_hook_card_confirm
    a9clut_hook_card_cancel
    a9clut_hook_file_pres_update
    a9clut_hook_file_confirm
    a9clut_hook_file_cancel
    a9clut_hook_file_exit
    a9clut_hook_confirm_pres_update
    a9clut_hook_confirm_ok
    a9clut_hook_confirm_cancel
    a9clut_hook_wait_tick
    a9clut_hook_delall_pres_update
    a9clut_hook_delall_ok
    a9clut_hook_delall_wait_tick
    a9clut_manage_subpage
    a9clut_t1_entries
    a9clut_t2_entries
    a9clut_t3_entries
    a9clut_t4_entries
    a9clut_t5_entries
    a9clut_t6_entries
    a9clut_t7_entries
)

MEMORY {
    clut_rx (rx) : ORIGIN = 0x095B0000, LENGTH = 192K
    clut_rw (rw) : ORIGIN = 0x095E0000, LENGTH = 64K
}

SECTIONS {
    . = 0x095B0000;
    .text : {
        KEEP(*(.text.trampolines))
        *(.text*)
    } > clut_rx

    .rodata : ALIGN(16) {
        *(.rodata*)
    } > clut_rx

    . = 0x095E0000;
    .clut_rw : ALIGN(16) {
        KEEP(*(.clut_rw))
    } > clut_rw

    .data.rel.ro : ALIGN(16) {
        *(.data.rel.ro*)
    } > clut_rw

    .got : ALIGN(16) {
        *(.got*)
    } > clut_rw

    .data : ALIGN(16) {
        *(.data*)
    } > clut_rw

    .bss (NOLOAD) : ALIGN(16) {
        *(.bss*)
        *(COMMON)
    } > clut_rw

    /DISCARD/ : {
        *(.comment*)
        *(.note*)
        *(.eh_frame*)
    }
}

/* --- Verified ILCE-9M3 4.00 stock appFw.so symbols --- */
clut_native_option_raw       = 0x01c9c44c;
clut_native_image_render     = 0x0194c98c;
clut_native_gauge_destroy    = 0x01944ea0;
clut_native_string_construct = 0x019869e8;
clut_native_string_init      = 0x0198669c;
clut_native_string_render    = 0x019873b8;
clut_native_string_destroy   = 0x01987328;
clut_native_string_param     = 0x0192e658;
clut_native_widget_parent    = 0x017bdb80;
clut_malloc                  = 0x017bb250;
clut_free                    = 0x017bd4b0;
clut_usleep                  = 0x017bc730;
PROVIDE(clut_dlsym           = 0x017bc4e0);
PROVIDE(clut_dlopen          = 0x017bc160);
PROVIDE(clut_dlclose         = 0x017bd3d0);
PROVIDE(og_stock_list            = 0x01c9274c);
PROVIDE(og_stock_select_by_id    = 0x01c9c47c);
PROVIDE(og_stock_commit_by_id    = 0x01c9c578);
PROVIDE(og_stock_opt2raw         = 0x01c9c3b0);
PROVIDE(og_stock_selected_option = 0x01c895c4);
PROVIDE(og_stock_raw_only           = 0x01c928ac);
PROVIDE(og_stock_cb88               = 0x01d4f634);
PROVIDE(og_stock_is_leaf_prohibited = 0x01c92504);
PROVIDE(og_stock_is_opt_prohibited  = 0x01c925b8);
clut_native_sized_delete     = 0x017bc900;
clut_native_manager_get      = 0x02fd18f4;
clut_native_base_construct   = 0x02f01250;
clut_native_base_destroy     = 0x02effd20;
clut_native_empty_cancel     = 0x02effa18;
clut_native_empty_finish     = 0x02effa1c;
clut_native_register         = 0x0307e230;
clut_find_first              = 0x034559f4;
clut_find_next               = 0x03455a24;
clut_fsys_open               = 0x0345594c;
clut_fsys_read               = 0x03455980;
clut_fsys_close              = 0x0345596c;
clut_native_media_get        = 0x02848fe4;
clut_exec_infra_cmd          = 0x033258d0;
clut_native_queue_refresh    = 0x024e62cc;
clut_recv_imaging            = 0x017bc600;
clut_received_size           = 0x017bc440;
clut_received_source         = 0x017bd3e0;
clut_orig_leaf_402f          = 0x03332244;
clut_live_model_lock         = 0x02d50cbc;
clut_live_next_table         = 0x02865dc4;
clut_orig_live_send          = 0x032c996c;
clut_orig_still_batch_entry  = 0x032c79ac;
clut_orig_capture_cmd        = 0x03325bf0;
clut_orig_sequence_power_off = 0x031ff3c8;

clut_orig_t1_insert          = 0x01d4a0ec;
clut_orig_t2_insert          = 0x01d4a340;
clut_orig_t3_insert          = 0x01d4a594;
clut_orig_t4_insert          = 0x01d4a7e8;
clut_orig_t5_insert          = 0x01d4aa3c;
clut_orig_t6_insert          = 0x01d4ac90;
clut_orig_t7_insert          = 0x01d4aee4;

clut_original_menu_route     = 0x0223d86c;
clut_native_menu_mid         = 0x0284dadc;
clut_native_c6_opt_id        = 0x0284dba4;
clut_native_controller_state = 0x01bc8854;
clut_native_text_item        = 0x02186928;
clut_native_dialog_widget    = 0x01bd7134;
clut_native_assign_text      = 0x0193ef88;
clut_native_init_text_slot   = 0x01916fd4;
clut_0008_selected_row       = 0x0286c8ec;
clut_0004_selected_row       = 0x023e5aa8;
clut_0004_file_count1        = 0x028805a4;
clut_0004_file_count2        = 0x02874d88;

clut_orig_c6_dispatch        = 0x01b3d2f4;
clut_orig_import_wait_dispatch = 0x01a7587c;
clut_orig_delete_wait_dispatch = 0x01a7653c;
clut_orig_c7_dispatch        = 0x01b3d94c;
clut_orig_c6_pres_update     = 0x02269c0c;
clut_orig_c7_pres_update     = 0x0226e698;
clut_orig_pcm_process_evt    = 0x01f6091c;
clut_orig_slot_list_pres_update = 0x023ea13c;
clut_orig_file_pres_update      = 0x023e6b78;
clut_orig_confirm_pres_update   = 0x023e762c;
clut_orig_delall_pres_update    = 0x023ea5fc;
clut_orig_slot_list_up          = 0x023e96fc;
clut_orig_slot_list_down        = 0x023e97c8;
clut_orig_slot_list_touch0      = 0x023e90cc;
clut_orig_slot_list_touch1      = 0x023e91ac;
clut_orig_slot_list_cancel      = 0x023e8f58;

/* --- Chained targets (overridden by a9csnd_chain.ld in combined builds) --- */
PROVIDE(clut_chain_t1_insert              = 0x01d4a0ec);
PROVIDE(clut_chain_t2_insert              = 0x01d4a340);
PROVIDE(clut_chain_t3_insert              = 0x01d4a594);
PROVIDE(clut_chain_t4_insert              = 0x01d4a7e8);
PROVIDE(clut_chain_t5_insert              = 0x01d4aa3c);
PROVIDE(clut_chain_t6_insert              = 0x01d4ac90);
PROVIDE(clut_chain_t7_insert              = 0x01d4aee4);
PROVIDE(clut_chain_sequence_power_on      = 0x032013e4);
PROVIDE(clut_chain_snd_init_worker        = 0x02f225b8);
PROVIDE(clut_chain_menu_route             = 0x0223d86c);
PROVIDE(clut_chain_slot_list_pres_update  = 0x023ea13c);
PROVIDE(clut_chain_slot_list_up           = 0x023e96fc);
PROVIDE(clut_chain_slot_list_down         = 0x023e97c8);
PROVIDE(clut_chain_slot_list_touch0       = 0x023e90cc);
PROVIDE(clut_chain_slot_list_touch1       = 0x023e91ac);
PROVIDE(clut_chain_slot_list_confirm      = 0x023e92a0);
PROVIDE(clut_chain_slot_list_cancel       = 0x023e8f58);
PROVIDE(clut_chain_slot_action_confirm    = 0x023eb2ec);
PROVIDE(clut_chain_slot_action_cancel     = 0x023eaf7c);
PROVIDE(clut_chain_card_confirm           = 0x023e542c);
PROVIDE(clut_chain_card_cancel            = 0x023e5614);
PROVIDE(clut_chain_file_pres_update       = 0x023e6b78);
PROVIDE(clut_chain_file_confirm           = 0x023e66e0);
PROVIDE(clut_chain_file_cancel            = 0x023e5d00);
PROVIDE(clut_chain_file_menu              = 0x01b70724);
PROVIDE(clut_chain_confirm_pres_update    = 0x023e762c);
PROVIDE(clut_chain_confirm_ok             = 0x023e7200);
PROVIDE(clut_chain_confirm_cancel         = 0x023e73d0);
PROVIDE(clut_chain_wait_tick              = 0x023e8230);
PROVIDE(clut_chain_delall_pres_update     = 0x023ea5fc);
PROVIDE(clut_chain_delall_ok              = 0x023ea40c);
PROVIDE(clut_chain_delall_wait_tick       = 0x023ea98c);
