#include "evf_grid_frame.h"
#include "cp_engine.h"
#include "live_origin.h"
#include "cache_common.h"

enum { ACTIVE = 0x205bfac, REFLECT = 0x20592e6, CALLBACK = 0x205e470,
       SLOT0 = 0x2059ff0, STRIDE = 0xa94, READY = 0x120 };
static uint32_t byte_at(uintptr_t p) { return *(const volatile uint8_t *)p; }
static uint32_t epoch(void) { return __atomic_load_n(&g_a9clut_cp.evf.epoch,__ATOMIC_ACQUIRE); }
static uint32_t owner(void) { return __atomic_load_n(&g_a9clut_cp.active_marker,__ATOMIC_ACQUIRE); }
static int direct(void) {
    return byte_at(REFLECT)==1 && *(const volatile uint32_t *)(uintptr_t)CALLBACK==0x48371du;
}
int a9evf_grid_frame_begin(a9evf_grid_frame *f) {
    if (!f) return 0;
    *f=(a9evf_grid_frame){0};
    uint32_t t=a9clut_cp_live_ticket(), e=epoch(), s=byte_at(ACTIVE), m=owner();
    if (!t || (e&3u) || e>UINT32_MAX-4u || s>1 || !direct() ||
        !a9clut_is_custom_marker(m) || byte_at(SLOT0+s*STRIDE+READY)!=1 ||
        e!=epoch() || s!=byte_at(ACTIVE) || t!=a9clut_cp_live_ticket()) return 0;
    *f=(a9evf_grid_frame){t,e,s,m};
    return 1;
}
static int published(const a9evf_grid_frame *f) {
    uint32_t s=f->slot^1u;
    return f->ticket && s<2 && !(f->epoch&3u) && f->epoch<=UINT32_MAX-4u &&
           epoch()==f->epoch+4u && byte_at(ACTIVE)==s && byte_at(SLOT0+s*STRIDE+READY)==1 &&
           __atomic_load_n(&g_a9clut_cp.evf.slot[s].owner,__ATOMIC_ACQUIRE)==f->marker &&
           owner()==f->marker && a9clut_is_custom_marker(f->marker) && direct() &&
           a9clut_cp_live_ticket()==f->ticket;
}
const void *a9evf_grid_frame_project(const a9evf_grid_frame *f, const void *stock_desc,
                                     a9evf_grid_work *w) {
    if (!f || !stock_desc || !w || !published(f)) return stock_desc;
    const uint8_t *src=stock_desc;
    if (src[0x18]!=1) return stock_desc;
    uint32_t original;
    cache_copy(&original,src+0x14,4);
    if (!original || (original&3u)) return stock_desc;
    const a9clut_bank_payload *bank=a9clut_cp_bank_endpoint(a9clut_marker_to_bank(f->marker));
    if (a9clut_prepare_live_grid(bank,w->words,A9CLUT_GRID_WORDS)!=1) return stock_desc;
    cache_copy(w->desc,src,sizeof(w->desc));
    if (w->desc[5]!=original || ((const uint8_t *)w->desc)[0x18]!=1 || !published(f))
        return stock_desc;
    w->desc[5]=(uint32_t)(uintptr_t)w->words;
    return w->desc;
}
