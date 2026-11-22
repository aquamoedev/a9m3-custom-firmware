#include "a9csnd.h"
#include <string.h>

extern void *csnd_malloc(size_t);
extern void csnd_free(void *);

typedef struct {
    uint32_t magic;
    uint32_t count;
    uint32_t card;
    void *presenter;
    char display_names[A9_CSND_PICKER_CAPACITY][129];
} a9_file_model;

static a9_file_model *active_file_model;
static uint32_t file_model_lock;

static void fm_lock(void) {
    uint32_t exp;
    do { exp = 0; } while (!__atomic_compare_exchange_n(&file_model_lock, &exp, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED));
}
static void fm_unlock(void) {
    __atomic_store_n(&file_model_lock, 0, __ATOMIC_RELEASE);
}

void a9_selector_project_name(char out[129], const char *name, size_t n) {
    size_t cut = n;
    memset(out, 0, 129);
    if (!name || n == 0) return;
    if (n > 128u) {
        cut = 125u;
        while (cut && (((uint8_t)name[cut] & 0xc0u) == 0x80u)) --cut;
    }
    memcpy(out, name, cut);
    if (n > 128u) memcpy(out + cut, "...", 3);
}

/* Populate A9M3 scr7246_0004_presenter (verified offsets:
 *   +0xdc8 = u32 file_count
 *   +0xde8 = 60 x 0x58-byte file records
 *   +0x37c0 = u32 card_id
 * ) and bind active_file_model so copy_row_name serves display strings safely. */
int a9_selector_bind_presenter(const a9_picker_list *list, void *presenter) {
    uint32_t i;
    a9_file_model *m;
    uint8_t *p = (uint8_t *)presenter;
    if (!list || !presenter) return SS_INVALID;
    m = (a9_file_model *)csnd_malloc(sizeof(*m));
    if (!m) return SS_STORAGE;
    memset(m, 0, sizeof(*m));
    m->magic = 0x53464d44u;
    m->count = list->count;
    m->card = list->card;
    m->presenter = presenter;

    memset(p + 0xde8, 0, 60u * 0x58u);
    for (i = 0; i < list->count && i < A9_CSND_PICKER_CAPACITY; i++) {
        const a9_picker_entry *e = &list->entries[i];
        size_t n = e->name_bytes;
        a9_selector_project_name(m->display_names[i], e->name, n);
        if (n > 23u) {
            n = 23u;
            while (n && (((uint8_t)e->name[n] & 0xc0u) == 0x80u)) --n;
        }
        memcpy(p + 0xde8 + i * 0x58u, e->name, n);
        memcpy(p + 0xe28 + i * 0x58u, e->name, n);
    }
    memcpy(p + 0xdc8, &m->count, 4);
    memcpy(p + 0x37c0, &m->card, 4);

    fm_lock();
    a9_file_model *old = active_file_model;
    active_file_model = m;
    fm_unlock();
    if (old) csnd_free(old);
    return SS_OK;
}

void a9_selector_unbind_presenter(const void *presenter) {
    a9_file_model *old = 0;
    fm_lock();
    if (active_file_model && (!presenter || active_file_model->presenter == presenter)) {
        old = active_file_model;
        active_file_model = 0;
    }
    fm_unlock();
    if (old) csnd_free(old);
}

int a9_selector_copy_row_name(const void *presenter, uint32_t row, char out[129]) {
    int ok = 0;
    if (!out) return 0;
    memset(out, 0, 129);
    fm_lock();
    if (active_file_model && active_file_model->magic == 0x53464d44u &&
        active_file_model->presenter == presenter && row < active_file_model->count) {
        memcpy(out, active_file_model->display_names[row], 129);
        ok = 1;
    }
    fm_unlock();
    return ok;
}
