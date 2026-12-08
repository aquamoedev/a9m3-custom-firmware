#ifndef A9CLUT_EVF_GAMMA_H
#define A9CLUT_EVF_GAMMA_H
#include <stdint.h>
#include "evf_direct.h"

enum { A9EVF_NATIVE = 0, A9EVF_REUSE = 1, A9EVF_REBUILD = 2, A9EVF_PRIME = 3 };
enum { A9EVF_MAIN = 1, A9EVF_SOURCES = 2, A9EVF_DIRECT_COPY = 3,
       A9EVF_MAIN_METADATA = 4, A9EVF_VETO = 5 };
enum { A9EVF_BLOCK_BYTES = 0x47c, A9EVF_META_BYTES = 0x28 };

typedef struct {
    uint32_t owner;  /* 0 unknown, 1 original, or immutable CP bank marker */
    a9evf_direct_pair pair;
} a9evf_saved_slot;
typedef struct {
    uint32_t epoch;
    a9evf_saved_slot slot[2];
    a9evf_direct_pair factory;
} a9evf_history;

/* Local to one ordinary EVF refresh. Never pass this to a still, display,
 * or asynchronous consumer. The recipe is held by the immutable CP bank. */
typedef struct {
    uint32_t epoch, dst, owner, decision, seen;
    const uint8_t *recipe, *original;
    uint32_t ticket; /* Ordinary runtime source epoch; zero for the research adapter. */
} a9evf_job;

/* Call at the ordinary decision after its native comparator. Read the real
 * slot index and decision byte; eligible describes the native mode only.
 * NATIVE leaves the entire refresh to the original code. PRIME uses the
 * stock copy for one refresh without attributing it to the requested look. */
int a9evf_begin(uint32_t eligible, a9evf_job *out);
/* At the end of the ordinary copy branch, BEFORE the ready store.
 * Only these two pointers in the spare slot may change. */
int a9evf_after_copy(a9evf_job *job);
/* Observe original data. No event returns a substitute record. On SOURCES,
 * first/second are the X and Y source pointers. Automatic substitutions,
 * X fallback and native late overrides veto this refresh even on equal data. */
void a9evf_observe(a9evf_job *job, const void *work, uint32_t event,
                   const uint8_t *first, const uint8_t *second);
/* Only after the complete native callback returns, before the ready store. */
int a9evf_after_rebuild(a9evf_job *job);
/* Called after both native blocks have been written; completed=0 abandons
 * the attempt. Does not publish a slot or change the factory dirty flags. */
int a9evf_finish(const a9evf_job *job, uint32_t completed);
#endif
