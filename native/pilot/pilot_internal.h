#ifndef A9M3_PILOT_INTERNAL_H
#define A9M3_PILOT_INTERNAL_H
#include "pilot_runtime.h"
#ifdef _WIN32
#include <windows.h>
typedef SRWLOCK Mutex;
typedef CONDITION_VARIABLE Cond;
#define MUTEX_INIT SRWLOCK_INIT
#define COND_INIT CONDITION_VARIABLE_INIT
static inline void lock(Mutex *m) { AcquireSRWLockExclusive(m); }
static inline void unlock(Mutex *m) { ReleaseSRWLockExclusive(m); }
static inline void wake(Cond *c) { WakeAllConditionVariable(c); }
static inline void wait_cond(Cond *c, Mutex *m) { SleepConditionVariableSRW(c,m,INFINITE,0); }
#else
#include <pthread.h>
typedef pthread_mutex_t Mutex;
typedef pthread_cond_t Cond;
#define MUTEX_INIT PTHREAD_MUTEX_INITIALIZER
#define COND_INIT PTHREAD_COND_INITIALIZER
static inline void lock(Mutex *m) { pthread_mutex_lock(m); }
static inline void unlock(Mutex *m) { pthread_mutex_unlock(m); }
static inline void wake(Cond *c) { pthread_cond_broadcast(c); }
static inline void wait_cond(Cond *c, Mutex *m) { pthread_cond_wait(c,m); }
#endif
int pilot_ap_open(void);
void pilot_ap_close(void);
PilotStatus pilot_ap_read(uintptr_t, void *, size_t);
PilotStatus pilot_ap_patch(uintptr_t, const void *, const void *, size_t);
int pilot_cp_open(void);
void pilot_cp_close(void);
extern const PilotCpMemApi pilot_cp_table;
#ifdef PILOT_TESTING
/* Observations and single-use faults; absent from the release library. */
int pilot_ap_test_protect(int fail_next);
void pilot_cp_test_stats(unsigned *frames, unsigned *writes, int fail_verify);
#endif
#endif
