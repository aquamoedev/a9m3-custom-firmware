#include "ap_clut.h"

/* ============================================================================
 * Sony A9M3 (4.00) AP Color Property & Power Lifecycle Hooks
 * - Leaf 0x402F (0x03332244): injects custom marker 0xC0..0xFE when active
 * - Capture cmd (0x03325BF0): guarantees active custom marker synced to CP
 * - Power resume / quiesce: cleanly handles standby & mem-resume
 * ============================================================================ */

void a9clut_hook_leaf_402f(uint32_t *style_ptr, void *out_status) {
    a9clut_ap_state *st = a9clut_ap_get_state();
    uint32_t marker = __atomic_load_n(&st->active_marker, __ATOMIC_ACQUIRE);
    if (style_ptr && a9clut_is_custom_marker(marker) &&
        __atomic_load_n(&st->cp_synced, __ATOMIC_ACQUIRE)) {
        uint32_t local_style = marker;
        clut_orig_leaf_402f(&local_style, out_status);
        return;
    }
    clut_orig_leaf_402f(style_ptr, out_status);
}

void a9clut_hook_capture_cmd(void *a0, void *a1) {
#ifdef A9CLUT_LIBRARY_ONLY
    clut_orig_capture_cmd(a0, a1); return;
#endif
    a9clut_ap_state *st = a9clut_ap_get_state();
    uint32_t marker = __atomic_load_n(&st->active_marker, __ATOMIC_ACQUIRE);
    if (a9clut_is_custom_marker(marker) && !__atomic_load_n(&st->cp_synced, __ATOMIC_ACQUIRE)) {
        (void)a9clut_worker_submit(A9CLUT_REQ_BOOT_RESTORE, 0u, 0u, 0u, NULL);
        if (!clut_native_manager_get()) {
            (void)a9clut_worker_step_once();
        }
    }
    clut_orig_capture_cmd(a0, a1);
}

void a9clut_hook_power_resume(void) {
#ifdef A9CLUT_LIBRARY_ONLY
    return;
#endif
    a9clut_ap_state *st = a9clut_ap_get_state();
    if (!st->initialized) {
        if (a9clut_ap_backend_init() != P4L_OK) return;
    } else if (st->lib_ctx) {
        (void)p4_library_resume(st->lib_ctx);
    }
    (void)a9clut_worker_submit(A9CLUT_REQ_BOOT_RESTORE, 0u, 0u, 0u, NULL);
}

void a9clut_hook_power_quiesce(void) {
    a9clut_ap_state *st = a9clut_ap_get_state();
    if (!st->initialized) return;
    if (st->lib_ctx) p4_library_cancel(st->lib_ctx);
    __atomic_store_n(&st->cp_synced, 0u, __ATOMIC_RELEASE);
}
