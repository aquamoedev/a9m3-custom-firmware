#include "a9csnd.h"
#include <string.h>

extern void *csnd_malloc(size_t);
extern void csnd_free(void *);
extern int csnd_usleep(uint32_t);
extern void csnd_native_base_construct(void *);
extern void csnd_native_base_destroy(void *);
extern void csnd_native_sized_delete(void *, size_t);
extern void csnd_native_empty_cancel(void);
extern void csnd_native_empty_finish(void);
extern void csnd_native_register(void *manager, void *job, uint32_t seq_kind, int a3, int a4);
extern uintptr_t a9_get_aslr_base(void);

typedef struct {
    uintptr_t *vtable;
    uint32_t base_pad[4];
    uintptr_t private_vtable[7];
    uint32_t magic;
    uint32_t generation;
    uint32_t op;
    uint32_t opt_val;
    a9_worker_session *session;
} a9_private_job;

static uint32_t preview_seq;

static void job_destroy(a9_private_job *j) {
    if (j && j->magic == 0x534a4e44u) {
        j->magic = 0;
        if (j->session) {
            a9_session_release(j->session);
            j->session = 0;
        }
        csnd_native_base_destroy(j);
    }
}

static void job_delete(a9_private_job *j) {
    if (!j) return;
    job_destroy(j);
    csnd_native_sized_delete(j, sizeof(*j));
}

static void job_execute(a9_private_job *j) {
    a9_worker_session *s;
    int status = SS_INVALID;
    if (!j || j->magic != 0x534a4e44u) return;
    if (j->op == A9_OP_PREVIEW) {
        (void)csnd_usleep(30000u);
        if (j->generation == __atomic_load_n(&preview_seq, __ATOMIC_ACQUIRE)) {
            if (j->opt_val == A9_CSND_OPT_OFF) {
                a9_engine_preview_stop();
            } else if (j->opt_val >= A9_CSND_OPT_SLOT_A &&
                       j->opt_val <= A9_CSND_OPT_SLOT_D) {
                (void)a9_engine_preview_slot(j->opt_val - A9_CSND_OPT_SLOT_A);
            } else if (j->opt_val >= A9_CSND_OPT_VOL_1 &&
                       j->opt_val <= A9_CSND_OPT_VOL_3) {
                (void)a9_engine_preview_volume(j->opt_val - A9_CSND_OPT_VOL_1 + 1u);
            }
        }
        return;
    }
    if (!(s = j->session)) return;
    if (__atomic_load_n(&s->cancelled, __ATOMIC_ACQUIRE) ||
        j->generation != s->generation) {
        return;
    }
    __atomic_store_n(&s->phase, 1u, __ATOMIC_RELEASE);

    switch (j->op) {
    case A9_OP_SCAN:
        status = a9_sd_scan_wavs(s->media_snapshot, s->card, &s->list);
        break;
    case A9_OP_IMPORT:
        status = a9_sd_import_wav(s->media_snapshot, s->card, s->slot,
                                  s->selected_name, s->selected_name_bytes);
        break;
    case A9_OP_DELETE_SLOT:
        status = a9_store_delete_slot(s->slot);
        if (status == SS_OK && a9_store_get_selected() == 0u) {
            (void)a9_engine_apply_selection(0u);
        }
        break;
    case A9_OP_DELETE_ALL:
        status = a9_store_delete_all();
        if (status == SS_OK) {
            (void)a9_engine_apply_selection(0u);
        }
        break;
    default:
        status = SS_INVALID;
        break;
    }

    s->status = status;
    __atomic_store_n(&s->phase, 2u, __ATOMIC_RELEASE);
}

static void job_cancel(a9_private_job *j) {
    (void)j;
    csnd_native_empty_cancel();
}

static void job_abandon(a9_private_job *j) {
    (void)j;
    csnd_native_empty_finish();
}

a9_worker_session *a9_session_create(uint32_t generation, const uint8_t *media) {
    a9_worker_session *s;
    if (!generation || !media) return 0;
    s = (a9_worker_session *)csnd_malloc(sizeof(*s));
    if (!s) return 0;
    memset(s, 0, sizeof(*s));
    s->magic = 0x53534e44u;
    s->references = 1u;
    s->generation = generation;
    memcpy(s->media_snapshot, media, sizeof(s->media_snapshot));
    return s;
}

void a9_session_retain(a9_worker_session *s) {
    if (s && s->magic == 0x53534e44u) {
        __atomic_add_fetch(&s->references, 1u, __ATOMIC_ACQ_REL);
    }
}

void a9_session_release(a9_worker_session *s) {
    if (!s || s->magic != 0x53534e44u) return;
    if (__atomic_sub_fetch(&s->references, 1u, __ATOMIC_ACQ_REL) == 0u) {
        s->magic = 0;
        memset(s, 0, sizeof(*s));
        csnd_free(s);
    }
}

void a9_session_cancel(a9_worker_session *s) {
    if (s && s->magic == 0x53534e44u) {
        __atomic_store_n(&s->cancelled, 1u, __ATOMIC_RELEASE);
    }
}

int a9_session_submit(void *manager, a9_worker_session *s, uint32_t op,
                      uint32_t slot, uint32_t card,
                      const char *name, uint32_t name_bytes) {
    a9_private_job *j;
    if (!manager || !s || s->magic != 0x53534e44u || slot >= A9_CSND_SLOT_COUNT || card > 1u)
        return SS_INVALID;
    j = (a9_private_job *)csnd_malloc(sizeof(*j));
    if (!j) return SS_STORAGE;
    memset(j, 0, sizeof(*j));
    csnd_native_base_construct(j);
    j->private_vtable[0] = 0;
    j->private_vtable[1] = a9_get_aslr_base() + 0x0544fbb8u;
    j->private_vtable[2] = (uintptr_t)job_destroy;
    j->private_vtable[3] = (uintptr_t)job_delete;
    j->private_vtable[4] = (uintptr_t)job_execute;
    j->private_vtable[5] = (uintptr_t)job_cancel;
    j->private_vtable[6] = (uintptr_t)job_abandon;
    j->vtable = &j->private_vtable[2];
    j->magic = 0x534a4e44u;
    j->generation = s->generation;
    j->op = op;
    j->session = s;

    s->op = op;
    s->slot = slot;
    s->card = card;
    s->status = A9_CSND_BUSY;
    __atomic_store_n(&s->cancelled, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->phase, 0u, __ATOMIC_RELEASE);
    if (name && name_bytes && name_bytes < sizeof(s->selected_name)) {
        memcpy(s->selected_name, name, name_bytes);
        s->selected_name[name_bytes] = 0;
        s->selected_name_bytes = name_bytes;
    } else {
        s->selected_name[0] = 0;
        s->selected_name_bytes = 0;
    }

    a9_session_retain(s);
    csnd_native_register(manager, j, 0x1a6u, 0, 1);
    return SS_OK;
}

void a9_preview_cancel_pending(void) {
    __atomic_add_fetch(&preview_seq, 1u, __ATOMIC_RELEASE);
}

void a9_preview_submit_async(void *manager, uint32_t opt_val) {
    a9_private_job *j;
    uint32_t seq = __atomic_add_fetch(&preview_seq, 1u, __ATOMIC_RELEASE);
    if (!manager) {
        if (opt_val == A9_CSND_OPT_OFF) {
            a9_engine_preview_stop();
        } else if (opt_val >= A9_CSND_OPT_SLOT_A && opt_val <= A9_CSND_OPT_SLOT_D) {
            (void)a9_engine_preview_slot(opt_val - A9_CSND_OPT_SLOT_A);
        }
        return;
    }
    j = (a9_private_job *)csnd_malloc(sizeof(*j));
    if (!j) return;
    memset(j, 0, sizeof(*j));
    csnd_native_base_construct(j);
    j->private_vtable[0] = 0;
    j->private_vtable[1] = a9_get_aslr_base() + 0x0544fbb8u;
    j->private_vtable[2] = (uintptr_t)job_destroy;
    j->private_vtable[3] = (uintptr_t)job_delete;
    j->private_vtable[4] = (uintptr_t)job_execute;
    j->private_vtable[5] = (uintptr_t)job_cancel;
    j->private_vtable[6] = (uintptr_t)job_abandon;
    j->vtable = &j->private_vtable[2];
    j->magic = 0x534a4e44u;
    j->generation = seq;
    j->op = A9_OP_PREVIEW;
    j->opt_val = opt_val;
    csnd_native_register(manager, j, 0x1a6u, 0, 1);
}
