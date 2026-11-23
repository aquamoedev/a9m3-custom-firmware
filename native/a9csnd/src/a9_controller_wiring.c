#include "a9csnd.h"
#include <string.h>

extern void *csnd_malloc(size_t);
extern void csnd_free(void *);
extern uint8_t *csnd_native_media_get(void);
extern void *csnd_native_manager_get(void);
extern uint32_t *csnd_native_menu_mid(void);
extern uint32_t csnd_native_controller_state(void *);
extern uint32_t *csnd_1005_get_leaf(void);
extern uint32_t *csnd_1005_get_opt(void);
extern uint32_t *csnd_0008_selected_row(void);
extern uint32_t *csnd_0004_selected_row(void);
extern uint32_t *csnd_0004_file_count1(void);
extern uint32_t *csnd_0004_file_count2(void);
extern void *csnd_native_text_item(void **);
extern void *csnd_native_dialog_widget(void **);
extern void csnd_native_assign_text(void *, const char *);
extern void csnd_native_init_text_slot(void *);
extern uintptr_t csnd_original_menu_route(void *, const uint32_t *, const uint32_t *, const uint32_t *);
extern int csnd_original_slot_list_confirm(void *, const void *);
extern int csnd_original_slot_list_cancel(void *, const void *);
extern int csnd_original_slot_list_up(void *, const void *);
extern int csnd_original_slot_list_down(void *, const void *);
extern int csnd_original_slot_list_touch0(void *, const void *);
extern int csnd_original_slot_list_touch1(void *, const void *);
extern int csnd_original_slot_action_confirm(void *, const void *);
extern int csnd_original_slot_action_cancel(void *, const void *);
extern int csnd_original_card_confirm(void *, const void *);
extern int csnd_original_card_cancel(void *, const void *);
extern int csnd_original_file_confirm(void *, const void *);
extern int csnd_original_file_cancel(void *, const void *);
extern int csnd_original_file_menu(void *, const void *);
extern int csnd_original_file_home(void *, const void *);
extern int csnd_original_file_close_all(void *, const void *);
extern int csnd_original_confirm_ok(void *, const void *);
extern int csnd_original_confirm_cancel(void *, const void *);
extern int csnd_original_wait_tick(void *);
extern int csnd_original_delall_ok(void *, const void *);
extern int csnd_original_delall_wait_tick(void *);
extern void csnd_original_slot_list_pres_update(void *);
extern void csnd_original_file_pres_update(void *);
extern void csnd_original_slot_action_pres_update(void *);
extern void csnd_original_confirm_pres_update(void *);
extern void csnd_original_delall_pres_update(void *);
extern uintptr_t csnd_original_file_pres_snapshot(void *, void *);

extern int csnd_orig_list_aux0(void *, const void *);
extern int csnd_orig_list_aux1(void *, const void *);
extern int csnd_orig_act_aux0(void *, const void *);
extern int csnd_orig_act_aux1(void *, const void *);
extern int csnd_orig_file_aux0(void *, const void *);
extern int csnd_orig_file_aux1(void *, const void *);
extern int csnd_orig_file_aux2(void *, const void *);
extern int csnd_orig_file_aux3(void *, const void *);
extern int csnd_orig_conf_aux0(void *, const void *);
extern int csnd_orig_conf_aux1(void *, const void *);
extern int csnd_orig_conf_aux2(void *, const void *);
extern int csnd_orig_wait_aux0(void *, const void *);
extern int csnd_orig_wait_aux1(void *, const void *);
extern int csnd_orig_wait_aux2(void *, const void *);
extern int csnd_orig_wait_aux3(void *, const void *);
extern int csnd_orig_wait_aux4(void *, const void *);
extern int csnd_orig_wait_aux5(void *, const void *);
extern int csnd_orig_wait_aux6(void *, const void *);

extern int a9_selector_bind_presenter(const a9_picker_list *list, void *presenter);
extern void a9_selector_unbind_presenter(const void *presenter);
extern int a9_selector_copy_row_name(const void *presenter, uint32_t row, char out[129]);
extern void a9_selector_project_name(char out[129], const char *name, size_t n);

extern uintptr_t a9_get_aslr_base(void);

static inline void **native_presenter_slots(void) {
    return (void **)(a9_get_aslr_base() + 0x07358da0u);
}

typedef struct {
    uint32_t references;
    uint32_t closed;
    uint32_t generation;
    uint32_t slot;
    uint32_t card;
    uint32_t expected_scene;
    uint32_t phase;
    uint32_t selected_slot_row;
    uint32_t selected_file_row;
    uint32_t action_is_delete;
    uint32_t in_route;
    void *active_ctrl;
    uint32_t stack_len;
    void *stack_ctrl[12];
    uint32_t stack_scene[12];
    a9_worker_session *session;
    void *manager;
} a9_flow;

typedef struct {
    void *controller;
    a9_flow *owner;
    uint32_t scene;
    uint32_t routed;
} a9_binding;

static a9_binding bindings[16];
static a9_flow *active_flow;
static uint32_t next_gen = 1;
static uint32_t wiring_lock;

static inline void flow_lock(void) {
    uint32_t expected;
    do {
        expected = 0;
    } while (!__atomic_compare_exchange_n(&wiring_lock, &expected, 1u, 0,
                                          __ATOMIC_ACQUIRE, __ATOMIC_RELAXED));
}
static inline void flow_unlock(void) {
    __atomic_store_n(&wiring_lock, 0u, __ATOMIC_RELEASE);
}

static uint32_t native_slot_idx(void *controller) {
    uintptr_t base = a9_get_aslr_base() + 0x07358dc8u;
    uintptr_t at = (uintptr_t)controller;
    if (at < base || at - base >= 6u * 0x5000u || (at - base) % 0x5000u)
        return 0xffffffffu;
    return (uint32_t)((at - base) / 0x5000u);
}

static int is_flow_scene(uint32_t scene) {
    return scene == A9_SCENE_SLOT_LIST || scene == A9_SCENE_SLOT_ACTION ||
           scene == A9_SCENE_CARD_SELECT || scene == A9_SCENE_FILE_SELECT ||
           scene == A9_SCENE_IMPORT_CONFIRM || scene == A9_SCENE_DELETE_ALL_CONFIRM ||
           scene == A9_SCENE_WAIT || scene == A9_SCENE_DELETE_ALL_WAIT ||
           scene == A9_SCENE_NO_CARD;
}

static a9_binding *find_binding(void *controller) {
    uint32_t i;
    for (i = 0; i < 16u; i++) {
        if (bindings[i].controller == controller) return &bindings[i];
    }
    return 0;
}

static void retain_flow(a9_flow *f) {
    if (f) __atomic_add_fetch(&f->references, 1u, __ATOMIC_ACQ_REL);
}

static void release_flow(a9_flow *f) {
    if (!f) return;
    if (__atomic_sub_fetch(&f->references, 1u, __ATOMIC_ACQ_REL) > 0u) return;
    if (f->session) {
        a9_session_cancel(f->session);
        a9_session_release(f->session);
        f->session = 0;
    }
    memset(f, 0, sizeof(*f));
    csnd_free(f);
}

static a9_binding *ensure_binding(void *controller, uint32_t scene) {
    a9_binding *b;
    a9_flow *f;
    uint32_t i;
    flow_lock();
    b = find_binding(controller);
    if (b) {
        flow_unlock();
        return b;
    }
    f = active_flow;
    if (!controller || !f || __atomic_load_n(&f->closed, __ATOMIC_ACQUIRE) ||
        !is_flow_scene(scene)) {
        flow_unlock();
        return 0;
    }
    for (i = 0; i < 16u; i++) {
        if (!bindings[i].controller) {
            bindings[i] = (a9_binding){ controller, f, scene, 0 };
            retain_flow(f);
            if (f->stack_len < 12u) {
                f->stack_ctrl[f->stack_len] = controller;
                f->stack_scene[f->stack_len] = scene;
                f->stack_len++;
            }
            f->active_ctrl = controller;
            f->expected_scene = 0;
            flow_unlock();
            return &bindings[i];
        }
    }
    flow_unlock();
    return 0;
}

/* Swap 0008_pres/0004_pres column headers, 0005_pres prompt (0x56FFEB8/0x57001D0),
 * and 0009_pres Delete All prompt (0x5701418/0x5701730) while our flow is active. */
static void set_custom_headers(int enable) {
    uintptr_t base = a9_get_aslr_base();
    uint32_t lut_id = enable ? A9_TXT_HEADER_SOUND : 0x02008c7bu;
    uint32_t ae_id  = enable ? A9_TXT_EMPTY        : 0x021c6071u;
    uint32_t in_id  = enable ? A9_TXT_HEADER_MEDIA : 0x0200a927u;
    uint32_t c5_id  = enable ? A9_TXT_CONFIRM_IMPORT_HDR : 0x02006219u;
    uint32_t da_id  = enable ? A9_TXT_DELALL_PROMPT : 0x020061b9u;
    volatile uint32_t *p1 = (volatile uint32_t *)(base + 0x05700f08u);
    volatile uint32_t *p2 = (volatile uint32_t *)(base + 0x05700f50u);
    volatile uint32_t *p3 = (volatile uint32_t *)(base + 0x05700f98u);
    volatile uint32_t *q1 = (volatile uint32_t *)(base + 0x05701220u);
    volatile uint32_t *q2 = (volatile uint32_t *)(base + 0x05701268u);
    volatile uint32_t *q3 = (volatile uint32_t *)(base + 0x057012b0u);
    volatile uint32_t *c1 = (volatile uint32_t *)(base + 0x056ffeb8u);
    volatile uint32_t *c2 = (volatile uint32_t *)(base + 0x057001d0u);
    volatile uint32_t *d1 = (volatile uint32_t *)(base + 0x05701418u);
    volatile uint32_t *d2 = (volatile uint32_t *)(base + 0x05701730u);
    *p1 = lut_id; *q1 = lut_id;
    *p2 = ae_id;  *q2 = ae_id;
    *p3 = in_id;  *q3 = in_id;
    *c1 = c5_id;  *c2 = c5_id;
    *d1 = da_id;  *d2 = da_id;
}

static void set_file_picker_headers(void) {
    uintptr_t base = a9_get_aslr_base();
    volatile uint32_t *p1 = (volatile uint32_t *)(base + 0x05700f08u);
    volatile uint32_t *p2 = (volatile uint32_t *)(base + 0x05700f50u);
    volatile uint32_t *p3 = (volatile uint32_t *)(base + 0x05700f98u);
    volatile uint32_t *q1 = (volatile uint32_t *)(base + 0x05701220u);
    volatile uint32_t *q2 = (volatile uint32_t *)(base + 0x05701268u);
    volatile uint32_t *q3 = (volatile uint32_t *)(base + 0x057012b0u);
    *p1 = A9_TXT_HEADER_MEDIA; *q1 = A9_TXT_HEADER_MEDIA;
    *p2 = A9_TXT_EMPTY;        *q2 = A9_TXT_EMPTY;
    *p3 = A9_TXT_EMPTY;        *q3 = A9_TXT_EMPTY;
}

static void set_confirm_header_id(uint32_t tid) {
    uintptr_t base = a9_get_aslr_base();
    *(volatile uint32_t *)(base + 0x056ffeb8u) = tid;
    *(volatile uint32_t *)(base + 0x057001d0u) = tid;
}

static void close_flow(a9_flow *f) {
    if (!f) return;
    if (__atomic_exchange_n(&f->closed, 1, __ATOMIC_ACQ_REL) == 1u) return;
    f->expected_scene = 0;
    set_custom_headers(0);
    if (f->session) a9_session_cancel(f->session);
    if (active_flow == f) {
        active_flow = 0;
        release_flow(f);
    }
}

static int owned(a9_binding *b, uint32_t scene) {
    return b && b->scene == scene &&
           b->owner && !__atomic_load_n(&b->owner->closed, __ATOMIC_ACQUIRE) &&
           (b->owner->active_ctrl == b->controller || b->owner->active_ctrl == 0);
}

static void stack_refresh_phase(a9_flow *f) {
    if (!f || f->stack_len == 0u) return;
    uint32_t top_scn = f->stack_scene[f->stack_len - 1u];
    f->active_ctrl = f->stack_ctrl[f->stack_len - 1u];
    if (top_scn == A9_SCENE_SLOT_LIST) {
        f->phase = A9_UI_SLOT_LIST;
        set_custom_headers(1);
    } else if (top_scn == A9_SCENE_SLOT_ACTION) {
        f->phase = A9_UI_SLOT_ACTION;
    } else if (top_scn == A9_SCENE_CARD_SELECT) {
        f->phase = A9_UI_CARD_SELECT;
    } else if (top_scn == A9_SCENE_FILE_SELECT) {
        f->phase = A9_UI_FILE_LIST;
        set_file_picker_headers();
    } else if (top_scn == A9_SCENE_IMPORT_CONFIRM) {
        f->phase = f->action_is_delete ? A9_UI_CONFIRM_DELETE_SLOT : A9_UI_CONFIRM_IMPORT;
    }
}

/* A9M3 controller router sits at controller + 0x170, context at + 0x168. */
static int route_scene(a9_binding *b, uint32_t scene) {
    void *router;
    uintptr_t *vt;
    a9_flow *f = b->owner;
    if (__atomic_load_n(&f->closed, __ATOMIC_ACQUIRE)) return A9_CSND_NOT_READY;
    router = *(void **)((uint8_t *)b->controller + 0x170);
    if (!router || !(vt = *(uintptr_t **)router) || !vt[0]) return SS_INVALID;
    f->expected_scene = scene;
    f->in_route++;
    retain_flow(f);
    ((void (*)(void *, void *, const uint32_t *))vt[0])(
        router, (uint8_t *)b->controller + 0x168, &scene);
    f->in_route--;
    release_flow(f);
    return SS_OK;
}

static int route_pop_to(a9_binding *b, uint32_t scene) {
    void *router;
    uintptr_t *vt;
    a9_flow *f = b->owner;
    uint32_t invalid_scn = A9_SCENE_INVALID;
    if (__atomic_load_n(&f->closed, __ATOMIC_ACQUIRE)) return A9_CSND_NOT_READY;
    router = *(void **)((uint8_t *)b->controller + 0x170);
    if (!router || !(vt = *(uintptr_t **)router) || !vt[3]) return SS_INVALID;
    f->expected_scene = scene;
    f->in_route++;
    retain_flow(f);
    ((void (*)(void *, void *, const uint32_t *, const uint32_t *, uint32_t, uint32_t))vt[3])(
        router, (uint8_t *)b->controller + 0x168, &scene, &invalid_scn, 1u, 1u);
    f->in_route--;
    release_flow(f);
    return SS_OK;
}

static int route_back(a9_binding *b) {
    void *router;
    uintptr_t *vt;
    a9_flow *f = b->owner;
    if (!b || !f) return SS_INVALID;
    router = *(void **)((uint8_t *)b->controller + 0x170);
    if (!router || !(vt = *(uintptr_t **)router) || !vt[4]) return SS_INVALID;
    if (f->stack_len > 1u) {
        f->stack_len--;
        stack_refresh_phase(f);
        if (!__atomic_load_n(&f->closed, __ATOMIC_ACQUIRE)) {
            f->expected_scene = f->stack_scene[f->stack_len - 1u];
        }
    }
    f->in_route++;
    retain_flow(f);
    ((void (*)(void *, void *))vt[4])(router, (uint8_t *)b->controller + 0x168);
    f->in_route--;
    release_flow(f);
    return SS_OK;
}

/* --- 1. scr7001_1005 (0x2D3) Cursor-Hover Preview Hooks --- */

void a9_hook_setting_cursor_moved(void *controller) {
    uint32_t leaf_id, opt_id;
    (void)controller;
    leaf_id = *csnd_1005_get_leaf();
    if (leaf_id != A9_CSND_MENU_SELECT_LEAF && leaf_id != A9_CSND_MENU_VOLUME) return;
    opt_id = *csnd_1005_get_opt();
    a9_preview_submit_async(csnd_native_manager_get(), opt_id);
}

void a9_hook_setting_touch_row(void *controller, const void *msg) {
    uint32_t leaf_id;
    int32_t row;
    (void)controller;
    if (!msg) return;
    leaf_id = *csnd_1005_get_leaf();
    row = *(const int32_t *)((const uint8_t *)msg + 0xc) - 9;
    if (leaf_id == A9_CSND_MENU_SELECT_LEAF) {
        if (row >= 0 && row <= 4) {
            a9_preview_submit_async(csnd_native_manager_get(), A9_CSND_OPT_OFF + (uint32_t)row);
        }
    } else if (leaf_id == A9_CSND_MENU_VOLUME) {
        if (row >= 0 && row <= 2) {
            a9_preview_submit_async(csnd_native_manager_get(), A9_CSND_OPT_VOL_1 + (uint32_t)row);
        }
    }
}

void a9_hook_setting_exit(void *controller) {
    uint32_t leaf_id;
    (void)controller;
    leaf_id = *csnd_1005_get_leaf();
    if (leaf_id == A9_CSND_MENU_SELECT_LEAF || leaf_id == A9_CSND_MENU_VOLUME) {
        a9_preview_cancel_pending();
        a9_engine_preview_stop();
    }
}

/* --- 2. scr7001_1004 Menu Route Hook (0x5A0 导入/编辑, 0x5A1 删除所有) --- */

uintptr_t a9_hook_menu_route(void *controller, const uint32_t *scene,
                             const uint32_t *secondary, const uint32_t *third) {
    uint32_t mid = *csnd_native_menu_mid();
    a9_flow *f;
    void *manager;
    uint32_t gen;
    uintptr_t res;

    a9_engine_boot_init();

    if (!controller || !scene) return 0;
    if (!((mid == A9_CSND_MENU_IMPORT_EDIT && *scene == A9_SCENE_SLOT_LIST) ||
          (mid == A9_CSND_MENU_DELETE_ALL && *scene == A9_SCENE_DELETE_ALL_CONFIRM))) {
        if (active_flow && *scene != A9_SCENE_INVALID) close_flow(active_flow);
        set_custom_headers(0);
        return csnd_original_menu_route(controller, scene, secondary, third);
    }
    if (active_flow) close_flow(active_flow);

    manager = csnd_native_manager_get();
    if (!manager) return 0;
    f = (a9_flow *)csnd_malloc(sizeof(*f));
    if (!f) return 0;
    memset(f, 0, sizeof(*f));
    gen = next_gen++;
    if (!gen) gen = next_gen++;
    f->references = 1;
    f->generation = gen;
    f->manager = manager;
    f->expected_scene = *scene;
    f->phase = (mid == A9_CSND_MENU_IMPORT_EDIT)
                   ? A9_UI_SLOT_LIST
                   : A9_UI_CONFIRM_DELETE_ALL;
    active_flow = f;
    set_custom_headers(1);
    f->in_route++;
    res = csnd_original_menu_route(controller, scene, secondary, third);
    f->in_route--;
    return res;
}

/* --- 3. Controller Construction / Destruction Lifetime --- */

void a9_hook_ctrl_after_construct(void *controller, uint32_t scene) {
    a9_flow *f;
    uint32_t i;
    flow_lock();
    f = active_flow;
    if (!controller || !f || __atomic_load_n(&f->closed, __ATOMIC_ACQUIRE)) {
        flow_unlock();
        return;
    }
    if (f->expected_scene != scene &&
        !(f->expected_scene == 0u && is_flow_scene(scene))) {
        flow_unlock();
        return;
    }
    if (find_binding(controller)) {
        flow_unlock();
        return;
    }
    for (i = 0; i < 16u; i++) {
        if (!bindings[i].controller) {
            bindings[i] = (a9_binding){ controller, f, scene, 0 };
            retain_flow(f);
            f->expected_scene = 0;
            if (f->stack_len < 12u) {
                f->stack_ctrl[f->stack_len] = controller;
                f->stack_scene[f->stack_len] = scene;
                f->stack_len++;
            }
            f->active_ctrl = controller;
            flow_unlock();
            if (scene == A9_SCENE_SLOT_LIST) {
                set_custom_headers(1);
                *csnd_0008_selected_row() = f->selected_slot_row;
            } else if (scene == A9_SCENE_FILE_SELECT && f->session &&
                       f->phase == A9_UI_FILE_LIST) {
                uint32_t cnt = f->session->list.count;
                uint32_t s = native_slot_idx(controller);
                void **slots = native_presenter_slots();
                set_file_picker_headers();
                *csnd_0004_file_count1() = cnt;
                *csnd_0004_file_count2() = cnt;
                *csnd_0004_selected_row() = 0u;
                if (s < 6u && slots[s]) {
                    (void)a9_selector_bind_presenter(&f->session->list, slots[s]);
                }
            }
            return;
        }
    }
    flow_unlock();
}

void a9_hook_ctrl_before_destroy(void *controller) {
    a9_binding *b;
    a9_flow *f;
    uint32_t i, w = 0;
    int should_close;
    flow_lock();
    b = find_binding(controller);
    if (!b) {
        flow_unlock();
        return;
    }
    f = b->owner;
    if (b->scene == A9_SCENE_FILE_SELECT) {
        uint32_t s = native_slot_idx(controller);
        if (s < 6u) a9_selector_unbind_presenter(native_presenter_slots()[s]);
    }
    for (i = 0; i < f->stack_len; i++) {
        if (f->stack_ctrl[i] != controller) {
            f->stack_ctrl[w] = f->stack_ctrl[i];
            f->stack_scene[w] = f->stack_scene[i];
            w++;
        }
    }
    f->stack_len = w;
    if (f->active_ctrl == controller) {
        f->active_ctrl = (w > 0u) ? f->stack_ctrl[w - 1u] : 0;
    }
    memset(b, 0, sizeof(*b));
    should_close = (!f->in_route && f->references <= 1u && !f->expected_scene);
    flow_unlock();
    if (should_close) {
        close_flow(f);
    }
    release_flow(f);
}

static int start_scan_on_card(a9_binding *b, uint32_t card) {
    a9_flow *f = b->owner;
    const uint8_t *media = csnd_native_media_get();
    if (!f->session) {
        f->session = a9_session_create(f->generation, media);
        if (!f->session) return SS_STORAGE;
    }
    f->card = card;
    f->phase = A9_UI_SCANNING;
    if (a9_session_submit(f->manager, f->session, A9_OP_SCAN, f->slot, card, 0, 0) != SS_OK) {
        return A9_CSND_NOT_READY;
    }
    return route_scene(b, A9_SCENE_WAIT);
}

static int enter_card_or_scan(a9_binding *b) {
    const uint8_t *media = csnd_native_media_get();
    uint32_t single_card = 0;
    int n_cards = a9_sd_card_count(media, &single_card);
    if (n_cards == 1) {
        return start_scan_on_card(b, single_card);
    }
    b->owner->phase = A9_UI_CARD_SELECT;
    return route_scene(b, A9_SCENE_CARD_SELECT);
}

/* --- 4. scr7246_0008 (0x156 Slot List: A/B/C/D) --- */

static size_t cstr_len(const char *s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

void a9_hook_slot_list_pres_update(void *presenter) {
    static const char *const slot_prefixes[4] = {
        "快门声音A: ", "快门声音B: ", "快门声音C: ", "快门声音D: "
    };
    static const uint32_t slot_titles[4] = {
        A9_TXT_SLOT_A, A9_TXT_SLOT_B, A9_TXT_SLOT_C, A9_TXT_SLOT_D
    };
    a9_flow *f = active_flow;
    uint8_t *view, *table;
    void *ref;
    uint32_t row;

    if (!f || __atomic_load_n(&f->closed, __ATOMIC_ACQUIRE)) {
        csnd_original_slot_list_pres_update(presenter);
        return;
    }
    csnd_original_slot_list_pres_update(presenter);
    if (!presenter) return;

    view = *(uint8_t **)((uint8_t *)presenter + 0x20);
    if (!view) return;
    ref = view + 0x18;
    table = (uint8_t *)csnd_native_text_item(&ref);
    if (!table) return;

    *(uint32_t *)(table + 0x219e98) = A9_CSND_SLOT_COUNT;
    *(uint32_t *)(table + 0x219e9c) = A9_CSND_SLOT_COUNT;
    for (row = 0; row < 6u; row++) {
        uint8_t *r = table + row * 0x990u;
        a9_slot_meta meta;
        const char *mtxt;
        char col1_buf[129];
        size_t pfx_len, m_len;
        if (row >= A9_CSND_SLOT_COUNT) {
            *(uint8_t *)(r + 0x9a8) = 0u;
            continue;
        }
        a9_store_get_slot_meta(row, &meta);
        mtxt = (meta.filled && meta.media_name[0]) ? meta.media_name : "(未导入)";
        pfx_len = cstr_len(slot_prefixes[row]);
        m_len = cstr_len(mtxt);
        if (m_len > 128u - pfx_len) m_len = 128u - pfx_len;
        memcpy(col1_buf, slot_prefixes[row], pfx_len);
        memcpy(col1_buf + pfx_len, mtxt, m_len);
        col1_buf[pfx_len + m_len] = 0;

        /* Col 1 (+0x40): "快门声音A: duang.wav" via A9_TXT_FMT_V1 (${v1}) */
        *(uint32_t *)(r + 0x40) = A9_TXT_FMT_V1;
        csnd_native_init_text_slot(r + 0x44);
        csnd_native_assign_text(r + 0x44, col1_buf);
        *(uint32_t *)(r + 0x328) = 1u;
        /* Col 2 (+0x348 in 0008_pres): hide stock SG3/SL3 */
        *(uint32_t *)(r + 0x344) = 0xffffffffu;
        *(uint32_t *)(r + 0x348) = 0xffffffffu;
        *(uint32_t *)(r + 0x630) = 0u;
        /* Col 3 (+0x650): media name ("duang.wav" / "(未导入)") */
        *(uint32_t *)(r + 0x650) = A9_TXT_FMT_V1;
        csnd_native_init_text_slot(r + 0x654);
        csnd_native_assign_text(r + 0x654, mtxt);
        *(uint32_t *)(r + 0x938) = 1u;
        *(uint32_t *)(r + 0x950) = 0x11u;
        *(uint8_t *)(r + 0x9a6) = 1u;
        *(uint8_t *)(r + 0x9a8) = 1u;
        (void)slot_titles;
    }
}

int a9_hook_slot_list_up(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_SLOT_LIST);
    uint32_t cur;
    if (!b) return csnd_original_slot_list_up(controller, msg);
    if (!owned(b, A9_SCENE_SLOT_LIST)) return 1;
    cur = *csnd_0008_selected_row();
    if (cur == 0u) {
        csnd_original_slot_list_down(controller, msg);
        csnd_original_slot_list_down(controller, msg);
        csnd_original_slot_list_down(controller, msg);
    } else {
        csnd_original_slot_list_up(controller, msg);
    }
    cur = *csnd_0008_selected_row();
    if (cur >= A9_CSND_SLOT_COUNT) cur = A9_CSND_SLOT_COUNT - 1u;
    b->owner->selected_slot_row = cur;
    return 1;
}

int a9_hook_slot_list_down(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_SLOT_LIST);
    uint32_t cur;
    if (!b) return csnd_original_slot_list_down(controller, msg);
    if (!owned(b, A9_SCENE_SLOT_LIST)) return 1;
    cur = *csnd_0008_selected_row();
    if (cur + 1u >= A9_CSND_SLOT_COUNT) {
        csnd_original_slot_list_up(controller, msg);
        csnd_original_slot_list_up(controller, msg);
        csnd_original_slot_list_up(controller, msg);
    } else {
        csnd_original_slot_list_down(controller, msg);
    }
    cur = *csnd_0008_selected_row();
    if (cur >= A9_CSND_SLOT_COUNT) cur = 0u;
    b->owner->selected_slot_row = cur;
    return 1;
}

int a9_hook_slot_list_touch0(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_SLOT_LIST);
    int rc;
    uint32_t row;
    if (!b) return csnd_original_slot_list_touch0(controller, msg);
    if (!owned(b, A9_SCENE_SLOT_LIST)) return 1;
    if (msg && *(const uint32_t *)((const uint8_t *)msg + 0x30) >= A9_CSND_SLOT_COUNT)
        return 1;
    rc = csnd_original_slot_list_touch0(controller, msg);
    row = *csnd_0008_selected_row();
    if (row >= A9_CSND_SLOT_COUNT) row = 0u;
    b->owner->selected_slot_row = row;
    return rc;
}

int a9_hook_slot_list_touch1(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_SLOT_LIST);
    int rc;
    uint32_t row;
    if (!b) return csnd_original_slot_list_touch1(controller, msg);
    if (!owned(b, A9_SCENE_SLOT_LIST)) return 1;
    if (msg && *(const uint32_t *)((const uint8_t *)msg + 0x18) >= A9_CSND_SLOT_COUNT)
        return 1;
    rc = csnd_original_slot_list_touch1(controller, msg);
    row = *csnd_0008_selected_row();
    if (row >= A9_CSND_SLOT_COUNT) row = 0u;
    b->owner->selected_slot_row = row;
    return rc;
}

int a9_hook_slot_list_confirm(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_SLOT_LIST);
    a9_flow *f;
    a9_slot_meta meta;
    uint32_t row;
    if (!b) return csnd_original_slot_list_confirm(controller, msg);
    if (!owned(b, A9_SCENE_SLOT_LIST)) return 1;
    f = b->owner;
    row = *csnd_0008_selected_row();
    if (row >= A9_CSND_SLOT_COUNT) row = 0;
    f->slot = row;
    f->selected_slot_row = row;
    a9_store_get_slot_meta(row, &meta);
    if (!meta.filled) {
        if (enter_card_or_scan(b) != SS_OK) {
            f->phase = A9_UI_SLOT_LIST;
            route_pop_to(b, A9_SCENE_SLOT_LIST);
        }
    } else {
        f->phase = A9_UI_SLOT_ACTION;
        route_scene(b, A9_SCENE_SLOT_ACTION);
    }
    return 1;
}

int a9_hook_slot_list_cancel(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_SLOT_LIST);
    a9_flow *f;
    if (!b) return csnd_original_slot_list_cancel(controller, msg);
    f = b->owner;
    close_flow(f);
    f->in_route++;
    retain_flow(f);
    csnd_original_slot_list_cancel(controller, msg);
    f->in_route--;
    release_flow(f);
    return 1;
}

/* --- 5. scr7246_0011 (0x147 Slot Action: Import/Replace | Delete | Cancel) --- */

void a9_hook_slot_action_pres_update(void *presenter) {
    csnd_original_slot_action_pres_update(presenter);
}

int a9_hook_slot_action_confirm(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_SLOT_ACTION);
    a9_flow *f;
    uint32_t st;
    if (!b) return csnd_original_slot_action_confirm(controller, msg);
    if (!owned(b, A9_SCENE_SLOT_ACTION)) return 1;
    f = b->owner;
    st = csnd_native_controller_state((uint8_t *)controller + 0x190);
    /* Verified @ 0x23eb338..0x23eb5d0: st == 5 is Import/Replace, st == 4 is Delete, st == 3 is Cancel */
    if (st == 5u) {
        f->action_is_delete = 0;
        if (enter_card_or_scan(b) != SS_OK) {
            f->phase = A9_UI_SLOT_LIST;
            route_pop_to(b, A9_SCENE_SLOT_LIST);
        }
    } else if (st == 4u) {
        f->action_is_delete = 1;
        f->phase = A9_UI_CONFIRM_DELETE_SLOT;
        set_confirm_header_id(A9_TXT_FMT_V1);
        route_scene(b, A9_SCENE_IMPORT_CONFIRM);
    } else {
        route_back(b);
    }
    return 1;
}

int a9_hook_slot_action_cancel(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_SLOT_ACTION);
    if (!b) return csnd_original_slot_action_cancel(controller, msg);
    if (!owned(b, A9_SCENE_SLOT_ACTION)) return 1;
    route_back(b);
    return 1;
}

/* --- 6. scr7246_0003 (0x145 Card Select) --- */

int a9_hook_card_confirm(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_CARD_SELECT);
    uint32_t st, card;
    if (!b) return csnd_original_card_confirm(controller, msg);
    if (!owned(b, A9_SCENE_CARD_SELECT)) return 1;
    st = csnd_native_controller_state((uint8_t *)controller + 0x190);
    if (st != 7u && st != 8u) return 1;
    card = (st == 8u) ? 0u : 1u;
    if (start_scan_on_card(b, card) != SS_OK) {
        route_back(b);
    }
    return 1;
}

int a9_hook_card_cancel(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_CARD_SELECT);
    if (!b) return csnd_original_card_cancel(controller, msg);
    if (!owned(b, A9_SCENE_CARD_SELECT)) return 1;
    route_back(b);
    return 1;
}

/* --- 7. scr7246_0004 (0x154 WAV File List) --- */

uintptr_t a9_hook_file_pres_snapshot(void *dst, void *presenter) {
    a9_flow *f = active_flow;
    uintptr_t res = csnd_original_file_pres_snapshot(dst, presenter);
    if (f && !__atomic_load_n(&f->closed, __ATOMIC_ACQUIRE) &&
        f->session && f->phase == A9_UI_FILE_LIST) {
        (void)a9_selector_bind_presenter(&f->session->list, presenter);
    }
    return res;
}

void a9_hook_file_pres_update(void *presenter) {
    a9_flow *f = active_flow;
    uint8_t *view, *table;
    void *ref;
    uint32_t row, count, sel, first_row;

    if (!f || __atomic_load_n(&f->closed, __ATOMIC_ACQUIRE)) {
        csnd_original_file_pres_update(presenter);
        return;
    }
    csnd_original_file_pres_update(presenter);
    if (!presenter || !f->session) return;

    view = *(uint8_t **)((uint8_t *)presenter + 0x20);
    if (!view) return;
    ref = view + 0x18;
    table = (uint8_t *)csnd_native_text_item(&ref);
    if (!table) return;

    count = f->session->list.count;
    sel = *csnd_0004_selected_row();
    if (sel >= count) sel = (count > 0u) ? (count - 1u) : 0u;
    first_row = (sel >= 6u) ? (sel - 5u) : 0u;
    *(uint32_t *)(table + 0x219e98) = count;
    *(uint32_t *)(table + 0x219e9c) = (count < 6u) ? count : 6u;
    *(uint32_t *)(table + 0x30) = sel - first_row;
    for (row = 0; row < 6u; row++) {
        uint8_t *r = table + row * 0x990u;
        uint32_t idx = first_row + row;
        char name_buf[129];
        if (idx >= count) {
            memset(r, 0, 0x990u);
            *(uint32_t *)(r + 0x40) = 0xffffffffu;
            *(uint32_t *)(r + 0x344) = A9_TXT_EMPTY;
            *(uint32_t *)(r + 0x650) = 0xffffffffu;
            *(uint8_t *)(r + 0x9a6) = 0u;
            *(uint8_t *)(r + 0x9a8) = 0u;
            continue;
        }
        const a9_picker_entry *ent = &f->session->list.entries[idx];
        a9_selector_project_name(name_buf, ent->name, ent->name_bytes);
        *(uint32_t *)(r + 0x40) = 0xffffffffu;
        *(uint32_t *)(r + 0x328) = 0u;
        *(uint32_t *)(r + 0x344) = 0x0207a029u;
        csnd_native_init_text_slot(r + 0x34c);
        csnd_native_assign_text(r + 0x34c, name_buf);
        *(uint32_t *)(r + 0x630) = 1u;
        *(uint32_t *)(r + 0x650) = 0xffffffffu;
        *(uint32_t *)(r + 0x938) = 0u;
        *(uint32_t *)(r + 0x950) = 0xfu;
        *(uint32_t *)(r + 0x970 + 0x00) = 1u;
        *(uint32_t *)(r + 0x970 + 0x04) = (f->card == 1u) ? 1u : 0u;
        *(uint32_t *)(r + 0x970 + 0x08) = ent->year;
        *(uint32_t *)(r + 0x970 + 0x0c) = ent->month;
        *(uint32_t *)(r + 0x970 + 0x10) = ent->day;
        *(uint32_t *)(r + 0x970 + 0x14) = ent->hour;
        *(uint32_t *)(r + 0x970 + 0x18) = ent->min;
        *(uint32_t *)(r + 0x970 + 0x1c) = ent->sec;
        *(uint32_t *)(r + 0x970 + 0x20) = 0x42u;
        *(uint32_t *)(r + 0x970 + 0x24) = 0x42u;
        *(uint8_t *)(r + 0x9a6) = 1u;
        *(uint8_t *)(r + 0x9a8) = 1u;
    }
}

int a9_hook_file_confirm(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_FILE_SELECT);
    a9_flow *f;
    uint32_t row;
    if (!b) return csnd_original_file_confirm(controller, msg);
    if (!owned(b, A9_SCENE_FILE_SELECT)) return 1;
    f = b->owner;
    if (!f->session || f->session->list.count == 0) return 1;
    row = *csnd_0004_selected_row();
    if (row >= f->session->list.count) row = 0;
    f->selected_file_row = row;
    f->session->selected_name_bytes = f->session->list.entries[row].name_bytes;
    memcpy(f->session->selected_name, f->session->list.entries[row].name,
           f->session->selected_name_bytes + 1u);
    f->action_is_delete = 0;
    f->phase = A9_UI_CONFIRM_IMPORT;
    set_confirm_header_id(A9_TXT_FMT_V1);
    route_scene(b, A9_SCENE_IMPORT_CONFIRM);
    return 1;
}

int a9_hook_file_cancel(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_FILE_SELECT);
    uint32_t i;
    int has_slot_list = 0;
    if (!b) return csnd_original_file_cancel(controller, msg);
    if (!owned(b, A9_SCENE_FILE_SELECT)) return 1;
    for (i = 0; i < b->owner->stack_len; i++) {
        if (b->owner->stack_scene[i] == A9_SCENE_SLOT_LIST) has_slot_list = 1;
    }
    b->owner->phase = A9_UI_SLOT_LIST;
    if (has_slot_list) {
        route_pop_to(b, A9_SCENE_SLOT_LIST);
    } else {
        route_back(b);
    }
    return 1;
}

int a9_hook_file_menu(void *controller, const void *msg) {
    a9_binding *b = find_binding(controller);
    if (b && b->owner) close_flow(b->owner);
    return csnd_original_file_menu(controller, msg);
}

int a9_hook_file_home(void *controller, const void *msg) {
    a9_binding *b = find_binding(controller);
    if (b && b->owner) close_flow(b->owner);
    return csnd_original_file_home(controller, msg);
}

int a9_hook_file_close_all(void *controller, const void *msg) {
    a9_binding *b = find_binding(controller);
    if (b && b->owner) close_flow(b->owner);
    return csnd_original_file_close_all(controller, msg);
}

/* --- 8. scr7246_0005 (0x15D Import / Delete-Slot Confirm) --- */

void a9_hook_confirm_pres_update(void *presenter) {
    static const char *const slot_letters[4] = { "A", "B", "C", "D" };
    a9_flow *f = active_flow;
    uint8_t *view;
    void *w_ref, *f_ref;
    uint8_t *w, *wf;
    char prompt[96];
    const char *fname = "";
    const char *sl = "A";
    if (!f || __atomic_load_n(&f->closed, __ATOMIC_ACQUIRE)) {
        csnd_original_confirm_pres_update(presenter);
        return;
    }
    set_confirm_header_id(A9_TXT_FMT_V1);
    csnd_original_confirm_pres_update(presenter);
    if (!presenter) return;
    view = *(uint8_t **)((uint8_t *)presenter + 0x20);
    if (!view) return;
    w_ref = view + 0x30;
    f_ref = view + 0x48;
    w = (uint8_t *)csnd_native_dialog_widget(&w_ref);
    wf = (uint8_t *)csnd_native_dialog_widget(&f_ref);
    if (f->slot < A9_CSND_SLOT_COUNT) sl = slot_letters[f->slot];
    if (f->action_is_delete) {
        a9_slot_meta meta;
        a9_store_get_slot_meta(f->slot, &meta);
        if (meta.media_name[0]) fname = meta.media_name;
        memcpy(prompt, "是否删除快门声音", 24);
        prompt[24] = sl[0];
        memcpy(prompt + 25, "？", 4);
    } else {
        if (f->session && f->session->selected_name[0]) fname = f->session->selected_name;
        memcpy(prompt, "是否导入到快门声音", 27);
        prompt[27] = sl[0];
        memcpy(prompt + 28, "？", 4);
    }
    if (w) {
        *(uint32_t *)(w + 0x33c) = 1u;
        csnd_native_init_text_slot(w + 0x58);
        csnd_native_assign_text(w + 0x58, prompt);
    }
    if (wf) {
        *(uint32_t *)(wf + 0x33c) = 1u;
        csnd_native_init_text_slot(wf + 0x58);
        csnd_native_assign_text(wf + 0x58, fname);
    }
}

int a9_hook_confirm_ok(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_IMPORT_CONFIRM);
    a9_flow *f;
    uint32_t st;
    if (!b) return csnd_original_confirm_ok(controller, msg);
    if (!owned(b, A9_SCENE_IMPORT_CONFIRM)) return 1;
    f = b->owner;
    st = csnd_native_controller_state((uint8_t *)controller + 0x190);
    /* Verified @ 0x23e7260: st == 7 is OK, st == 6 is Cancel in 0005_ctrl */
    if (st == 7u) {
        if (!f->session) {
            f->session = a9_session_create(f->generation, csnd_native_media_get());
            if (!f->session) { route_back(b); return 1; }
        }
        f->phase = A9_UI_SAVING;
        if (f->action_is_delete) {
            (void)a9_session_submit(f->manager, f->session, A9_OP_DELETE_SLOT,
                                    f->slot, 0, 0, 0);
        } else {
            (void)a9_session_submit(f->manager, f->session, A9_OP_IMPORT,
                                    f->slot, f->card,
                                    f->session->selected_name,
                                    f->session->selected_name_bytes);
        }
        route_scene(b, A9_SCENE_WAIT);
    } else {
        route_back(b);
    }
    return 1;
}

int a9_hook_confirm_cancel(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_IMPORT_CONFIRM);
    if (!b) return csnd_original_confirm_cancel(controller, msg);
    if (!owned(b, A9_SCENE_IMPORT_CONFIRM)) return 1;
    route_back(b);
    return 1;
}

/* --- 9. scr7246_0006 (0x298 Wait / Progress) --- */

int a9_hook_wait_tick(void *controller) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_WAIT);
    a9_flow *f;
    if (!b) return csnd_original_wait_tick(controller);
    if (!owned(b, A9_SCENE_WAIT)) return 1;
    f = b->owner;
    if (!f->session) {
        f->phase = A9_UI_SLOT_LIST;
        route_pop_to(b, A9_SCENE_SLOT_LIST);
        return 1;
    }
    if (__atomic_load_n(&f->session->phase, __ATOMIC_ACQUIRE) != 2u) return 1;
    if (f->phase == A9_UI_SCANNING) {
        if (f->session->status == SS_OK) {
            f->phase = A9_UI_FILE_LIST;
            set_file_picker_headers();
            route_scene(b, A9_SCENE_FILE_SELECT);
        } else {
            f->phase = A9_UI_SLOT_LIST;
            route_pop_to(b, A9_SCENE_SLOT_LIST);
        }
    } else {
        f->phase = A9_UI_SLOT_LIST;
        set_custom_headers(1);
        route_pop_to(b, A9_SCENE_SLOT_LIST);
        if (f->stack_len > 0u && f->stack_scene[0] == A9_SCENE_SLOT_LIST) {
            uint32_t s = native_slot_idx(f->stack_ctrl[0]);
            if (s < 6u && native_presenter_slots()[s]) {
                void *pres = native_presenter_slots()[s];
                uint8_t *view = *(uint8_t **)((uint8_t *)pres + 0x20);
                a9_hook_slot_list_pres_update(pres);
                if (view) {
                    void *vobj = *(void **)(view + 0x18);
                    uintptr_t *vt = vobj ? *(uintptr_t **)vobj : 0;
                    if (vt && vt[4]) {
                        ((void (*)(void *, uint32_t))vt[4])(vobj, 1u);
                    }
                }
            }
        }
    }
    return 1;
}

/* --- 10. scr7246_0009 (0x161 Delete All Confirm) & 0010 (0x29A Wait) --- */

void a9_hook_delall_pres_update(void *presenter) {
    a9_flow *f = active_flow;
    if (f && !__atomic_load_n(&f->closed, __ATOMIC_ACQUIRE)) {
        set_custom_headers(1);
    }
    csnd_original_delall_pres_update(presenter);
}

int a9_hook_delall_ok(void *controller, const void *msg) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_DELETE_ALL_CONFIRM);
    a9_flow *f;
    uint32_t st;
    if (!b) return csnd_original_delall_ok(controller, msg);
    if (!owned(b, A9_SCENE_DELETE_ALL_CONFIRM)) return 1;
    f = b->owner;
    st = csnd_native_controller_state((uint8_t *)controller + 0x190);
    /* Verified @ 0x23ea444: st == 6 is OK, st == 5 is Cancel in 0009_ctrl */
    if (st == 6u) {
        if (!f->session) {
            f->session = a9_session_create(f->generation, csnd_native_media_get());
            if (!f->session) { close_flow(f); route_back(b); return 1; }
        }
        f->phase = A9_UI_SAVING;
        (void)a9_session_submit(f->manager, f->session, A9_OP_DELETE_ALL, 0, 0, 0, 0);
        route_scene(b, A9_SCENE_DELETE_ALL_WAIT);
    } else {
        close_flow(f);
        route_back(b);
    }
    return 1;
}

int a9_hook_delall_wait_tick(void *controller) {
    a9_binding *b = ensure_binding(controller, A9_SCENE_DELETE_ALL_WAIT);
    a9_flow *f;
    if (!b) return csnd_original_delall_wait_tick(controller);
    if (!owned(b, A9_SCENE_DELETE_ALL_WAIT)) return 1;
    f = b->owner;
    if (!f->session || __atomic_load_n(&f->session->phase, __ATOMIC_ACQUIRE) == 2u) {
        close_flow(f);
        route_back(b);
    }
    return 1;
}

/* Auxiliary LUT controller handlers silenced while owned by custom sound flow. */
#define AUX_GUARD(name, orig_fn) \
    int a9_aux_##name(void *controller, const void *msg) { \
        a9_binding *b = find_binding(controller); \
        if (!b) return orig_fn(controller, msg); \
        return 1; \
    }

AUX_GUARD(list_aux0,  csnd_orig_list_aux0)
AUX_GUARD(list_aux1,  csnd_orig_list_aux1)
AUX_GUARD(act_aux0,   csnd_orig_act_aux0)
AUX_GUARD(act_aux1,   csnd_orig_act_aux1)
AUX_GUARD(file_aux0,  csnd_orig_file_aux0)
AUX_GUARD(file_aux1,  csnd_orig_file_aux1)
AUX_GUARD(file_aux2,  csnd_orig_file_aux2)
AUX_GUARD(file_aux3,  csnd_orig_file_aux3)
AUX_GUARD(conf_aux0,  csnd_orig_conf_aux0)
AUX_GUARD(conf_aux1,  csnd_orig_conf_aux1)
AUX_GUARD(conf_aux2,  csnd_orig_conf_aux2)
AUX_GUARD(wait_aux0,  csnd_orig_wait_aux0)
AUX_GUARD(wait_aux1,  csnd_orig_wait_aux1)
AUX_GUARD(wait_aux2,  csnd_orig_wait_aux2)
AUX_GUARD(wait_aux3,  csnd_orig_wait_aux3)
AUX_GUARD(wait_aux4,  csnd_orig_wait_aux4)
AUX_GUARD(wait_aux5,  csnd_orig_wait_aux5)
AUX_GUARD(wait_aux6,  csnd_orig_wait_aux6)
#undef AUX_GUARD
