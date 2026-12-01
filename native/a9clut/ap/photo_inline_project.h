#ifndef A9PHOTO_INLINE_PROJECT_H
#define A9PHOTO_INLINE_PROJECT_H
#include <stddef.h>
#include <stdint.h>
typedef struct {
    uint32_t epoch;
    uint8_t wire[0xa50];
} a9photo_inline_output;
_Static_assert(sizeof(a9photo_inline_output)==2644,"private packet plus session input");
int a9photo_project_inline(uint32_t,const uint8_t *,size_t,uint32_t,void *,size_t,
                          const uint8_t *,a9photo_inline_output *);
/* Research only; NOT installed. Same void result contract as native sender.
 * Caller supplies a negotiated epoch and a live formatter scope. Consumes
 * a 2644-byte local copy on eligible paths; nested measured depth is larger.
 * Actual caller stack headroom is not established. Disabled traffic bypasses
 * the copy frame.
 * Native allocation/locking may block. Do not retry on uncertain delivery. */
void a9photo_send_inline(uint32_t,const uint8_t *,size_t,uint32_t,void *,size_t,
                       const uint8_t *,uint32_t);
/* Zero-init before publication. open/retire are serialized lifecycle calls;
 * retire may overlap send, open requires the previous owning send returned.
 * External callers must still be quiesced before freeing storage. Epochs must
 * be negotiated and cold-boot unique; retained high-water alone is insufficient.
 * Busy/retired requests fall through without waiting. */
typedef struct {
    uint32_t state; /* 0 uninitialized; 1 open; 2 busy; 3 retired; 4 draining */
    a9photo_inline_output output;
} a9photo_send_workspace;
_Static_assert(sizeof(a9photo_send_workspace)==2648,"bounded send workspace");
int a9photo_send_workspace_open(a9photo_send_workspace *,uint32_t);
void a9photo_send_workspace_retire(a9photo_send_workspace *);
void a9photo_send_workspace_call(uint32_t,const uint8_t *,size_t,uint32_t,void *,size_t,
                                 const uint8_t *,a9photo_send_workspace *);
/* Research static owner: no external storage address accepted. */
int a9photo_send_owned_open(uint32_t);
void a9photo_send_owned_retire(void);
void a9photo_send_owned(uint32_t,const uint8_t *,size_t,uint32_t,void *,size_t,const uint8_t *);
#endif
