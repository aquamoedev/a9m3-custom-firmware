/* Exec mechanism test: fork + execve /bin/busybox writing a marker file.
 *
 * If /tmp/csnd-exec-ok appears on the camera after this worker runs, the
 * fork+exec mechanism works inside the jiritsu plugin context and the sshd
 * start failure is specific to sshd (config/binary), not the mechanism.
 */
typedef unsigned int u32;
typedef long long i64;
typedef unsigned char u8;

#define SYS_OPENAT   56
#define SYS_CLOSE    57
#define SYS_WRITE    64
#define SYS_EXIT     93
#define SYS_SETSID   157
#define SYS_FORK     220
#define SYS_EXECVE   221
#define SYS_WAIT4    260

static i64 sc6(i64 no, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x0 __asm__("x0") = a, x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c, x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    register i64 x8 __asm__("x8") = no;
    __asm__ volatile("svc 0" : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory", "cc");
    return x0;
}

static i64 sc4(i64 no, i64 a, i64 b, i64 c, i64 d) {
    return sc6(no, a, b, c, d, 0, 0);
}

struct Report {
    u8 magic[8];
    u32 version, reserved;
    i64 fork_pid, wait_status, child_exit, euid, pid;
};

static struct Report report;

__attribute__((visibility("default"))) void _init(void) {
    static const u8 magic[8] = {'A','9','E','X','E','C','1','\0'};
    for (u32 i = 0; i < 8; i++) report.magic[i] = magic[i];
    report.version = 1;
    report.euid = sc4(175, 0, 0, 0, 0);
    report.pid = sc4(172, 0, 0, 0, 0);

    i64 pid = sc4(SYS_FORK, 0, 0, 0, 0);
    report.fork_pid = pid;
    if (pid == 0) {
        sc4(SYS_SETSID, 0, 0, 0, 0);
        static char path[] = "/bin/busybox";
        static char arg0[] = "busybox";
        static char arg1[] = "sh";
        static char arg2[] = "-c";
        static char arg3[] = "echo ok > /tmp/csnd-exec-ok 2>&1";
        static char *argvv[] = {arg0, arg1, arg2, arg3, 0};
        static char *envp[] = {0};
        sc4(SYS_EXECVE, (i64)path, (i64)argvv, (i64)envp, 0);
        sc4(SYS_EXIT, 0x7F00, 0, 0, 0);
        __builtin_unreachable();
    }
    i64 status = 0;
    i64 w = sc4(SYS_WAIT4, pid, (i64)&status, 0, 0);
    report.wait_status = w;
    report.child_exit = (w == pid) ? status : -1;

    i64 fd = sc6(SYS_OPENAT, -100, (i64)"/tmp/jiritsu/csnd-exec.result",
                 0x241, 0644, 0, 0);
    if (fd >= 0) {
        u32 done = 0;
        while (done < sizeof(report)) {
            i64 n = sc6(SYS_WRITE, fd, (i64)((u8 *)&report + done),
                        sizeof(report) - done, 0, 0, 0);
            if (n <= 0) break;
            done += (u32)n;
        }
        sc4(SYS_CLOSE, fd, 0, 0, 0);
    }
}
