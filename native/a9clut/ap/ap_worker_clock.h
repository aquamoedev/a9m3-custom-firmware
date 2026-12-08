#ifndef A9CLUT_WORKER_CLOCK_H
#define A9CLUT_WORKER_CLOCK_H
#include <stdint.h>
static inline uint64_t now_seconds(void) {
    long ts[2] = {0, 0};
    register long x8 __asm__("x8") = 113; /* Linux AArch64 clock_gettime */
    register long x0 __asm__("x0") = 1; /* CLOCK_MONOTONIC */
    register long x1 __asm__("x1") = (long)ts;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0 == 0 ? (uint64_t)ts[0] + 1u : 0;
}
#endif
