#include "ap_clut.h"

/* ============================================================================
 * Sony A9M3 (4.00) AP Color Property & Power Lifecycle Hooks
 * - Preserve the original input objects for both native color packet builders.
 * - Power resume / quiesce: cleanly handles standby & mem-resume
 * ============================================================================ */

void a9clut_hook_leaf_402f(void *request, void *out_status) {
    /* The stock builder reads two 32-bit fields at request+4 and +8. */
    clut_orig_leaf_402f(request, out_status);
}

void a9clut_hook_capture_cmd(void *a0, void *a1) {
    /* A capture is not a safe point for a blocking upload or restore. */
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
