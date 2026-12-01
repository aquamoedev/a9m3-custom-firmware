/* Research CP only. A single serialized lifecycle owner prepares once after
 * heap initialization, before creation callbacks; shooting callbacks never
 * allocate. Close requires all external callers stopped, not just empty cells.
 * Do not reopen after close in this boot (old tickets must not recur).
 */
#include "photo_task.h"

_Static_assert(sizeof(a9photo_book)==3928,"expected capture book allocation");
static a9photo_book *owned;
static uint32_t closed;

void a9photo_book_boot(void){
    /* If RAM survived without orderly close, allocator lifetime is unknown.
     * Never dereference/free that pointer. Quarantine until a clean reset. */
    if(owned)closed=1; /* preserve an already closed state across retained RAM */
}
int a9photo_book_accepts(const a9photo_book *book){
    /* Compare the address only; a retired allocation may no longer be mapped. */
    return book && !closed && book==owned && g_a9clut_cp.initialized;
}
a9photo_book *a9photo_book_prepare(void){
    if(closed || !g_a9clut_cp.initialized)return NULL;
    if(!owned){
        a9photo_book *p=a9clut_cp_malloc(sizeof(*p));
        if(!p)return NULL;
        *p=(a9photo_book){0};
        owned=p;
    }
    return owned;
}
int a9photo_book_close(void){
    if(closed || !owned)return 0;
    for(unsigned i=0;i<A9PHOTO_MAX_SLOTS;i++)
        if(__atomic_load_n(&owned->cell[i],__ATOMIC_ACQUIRE)&255u)return 0;
    a9photo_book *p=owned; owned=NULL; closed=1;
    a9clut_cp_free(p);return 1;
}
