// One clone3 that shares the daemon's memory until an exec from a sealed memfd, into new user, pid
// and mount namespaces and a chosen cgroup, with a pidfd. Then: what does it cost, and which newer
// flags exist?
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#if !defined(__x86_64__)
#error "x86-64 only: the child starts by returning into an address left on its stack"
#endif
#ifndef CLONE_INTO_CGROUP
#define CLONE_INTO_CGROUP (1ULL << 33)
#endif
#define X_AUTOREAP (1ULL << 34)
#define X_NNP (1ULL << 35)
#define X_AUTOKILL (1ULL << 36)
#define X_EMPTY_MNTNS (1ULL << 37)
extern char **environ;
static int g_exe = -1, g_err = 0;
static char *g_argv[] = {"supervisor", NULL};
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}
// The child's whole life before the exec. It shares the parent's memory, so it touches nothing
// else.
__attribute__((noreturn)) static void child_entry(void) {
    syscall(SYS_execveat, g_exe, "", g_argv, environ, AT_EMPTY_PATH);
    g_err = errno;
    syscall(SYS_exit, 127);
    __builtin_unreachable();
}
// clone3 on a stack of the child's own. The top slot holds child_entry's address, so the child's
// return from the syscall wrapper lands there instead of in the parent's frames.
static long spawn(uint64_t flags, int cgroup_fd, int *pidfd) {
    static char *stack;
    if (!stack)
        stack = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK,
                     -1, 0);
    uintptr_t top = ((uintptr_t)stack + (1 << 20)) & ~(uintptr_t)15;
    top -= 16;
    *(void **)top = (void *)child_entry;
    struct clone_args a = {0};
    a.flags = flags;
    a.pidfd = (uint64_t)(uintptr_t)pidfd;
    a.exit_signal = (flags & X_AUTOREAP) ? 0 : SIGCHLD;
    a.stack = (uint64_t)(uintptr_t)stack;
    a.stack_size = top - (uintptr_t)stack;
    a.cgroup = cgroup_fd;
    return syscall(SYS_clone3, &a, sizeof a);
}
int main(int argc, char **argv) {
    // The supervisor's binary, in a sealed memfd.
    // The lifeline first, so the supervisor's end is fd 3 and nothing else lands there. The
    // daemon's end is close-on-exec, or the supervisor would hold it open against itself.
    int life[2];
    pipe(life);
    if (life[0] != 3) {
        dup2(life[0], 3);
        close(life[0]);
    }
    fcntl(life[1], F_SETFD, FD_CLOEXEC);
    int src = open(argv[1], O_RDONLY);
    int wfd = memfd_create("supervisor", MFD_ALLOW_SEALING | MFD_CLOEXEC);
    char buf[65536];
    ssize_t n;
    while ((n = read(src, buf, sizeof buf)) > 0)
        write(wfd, buf, n);
    close(src);
    fchmod(wfd, 0555);
    printf("seal the memfd: %s\n",
           fcntl(wfd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE) == 0
               ? "ok"
               : strerror(errno));
    // Keep a read-only handle and drop the writable one: an exec refuses a file someone can still
    // write.
    char pp[64];
    snprintf(pp, sizeof pp, "/proc/self/fd/%d", wfd);
    g_exe = open(pp, O_RDONLY | O_CLOEXEC);
    close(wfd);
    // A cgroup leaf to be born in, when we sit in a delegated cgroup.
    char own[512] = "", path[700];
    FILE *f = fopen("/proc/self/cgroup", "r");
    fgets(own, sizeof own, f);
    fclose(f);
    own[strcspn(own, "\n")] = 0;
    snprintf(path, sizeof path, "/sys/fs/cgroup%s/daemon", strchr(own, '/'));
    mkdir(path, 0755);
    char procs[760];
    snprintf(procs, sizeof procs, "%s/cgroup.procs", path);
    f = fopen(procs, "w");
    int moved = f && fprintf(f, "%d", getpid()) > 0;
    if (f)
        fclose(f);
    snprintf(path, sizeof path, "/sys/fs/cgroup%s/box-1", strchr(own, '/'));
    mkdir(path, 0755);
    int cg = open(path, O_RDONLY | O_DIRECTORY);
    printf("delegated cgroup: %s (moved self to a leaf: %s)\n", cg >= 0 ? "yes" : "no",
           moved ? "yes" : "no");

    uint64_t base = CLONE_VM | CLONE_VFORK | CLONE_PIDFD | CLONE_NEWUSER | CLONE_NEWPID |
                    CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS | (cg >= 0 ? CLONE_INTO_CGROUP : 0);
    int pidfd = -1;
    long pid = spawn(base, cg, &pidfd);
    if (pid < 0) {
        printf("clone3(VM|VFORK|PIDFD|NEWUSER|NEWPID|NEWNS|NEWIPC|NEWUTS%s): %s\n",
               cg >= 0 ? "|INTO_CGROUP" : "", strerror(errno));
        return 1;
    }
    printf("clone3(VM|VFORK|PIDFD|NEWUSER|NEWPID|NEWNS|NEWIPC|NEWUTS%s): pid %ld, pidfd %d, exec "
           "errno %d\n",
           cg >= 0 ? "|INTO_CGROUP" : "", pid, pidfd, g_err);
    usleep(200000);
    char link[64], target[128] = "";
    snprintf(link, sizeof link, "/proc/%ld/exe", pid);
    ssize_t l = readlink(link, target, sizeof target - 1);
    if (l > 0)
        target[l] = 0;
    int w = open(link, O_WRONLY);
    printf("the daemon sees its exe as: %s; open for writing: %s\n",
           l > 0 ? target : strerror(errno), w < 0 ? strerror(errno) : "OPENED");
    close(life[1]); // the daemon lets go of the lifeline
    struct pollfd p = {pidfd, POLLIN, 0};
    int gone = poll(&p, 1, 3000);
    printf("after the lifeline closed: supervisor %s\n",
           gone == 1 ? "exited (pidfd readable)" : "STILL RUNNING");
    waitpid(pid, NULL, 0);
    close(pidfd);

    // Which newer clone3 flags does this kernel take?
    struct {
        const char *name;
        uint64_t flags;
    } probes[] = {{"CLONE_NNP", X_NNP},
                  {"CLONE_AUTOREAP", X_AUTOREAP},
                  {"CLONE_PIDFD_AUTOKILL (+AUTOREAP+NNP)", X_AUTOKILL | X_AUTOREAP | X_NNP},
                  {"CLONE_EMPTY_MNTNS", X_EMPTY_MNTNS | CLONE_NEWNS}};
    g_exe = open("/bin/true", O_RDONLY);
    for (int i = 0; i < 4; i++) {
        int pf = -1;
        long c = spawn(CLONE_VM | CLONE_VFORK | CLONE_PIDFD | probes[i].flags, -1, &pf);
        printf("%s: %s\n", probes[i].name, c < 0 ? strerror(errno) : "accepted");
        if (c > 0) {
            if (!(probes[i].flags & X_AUTOREAP))
                waitpid(c, NULL, 0);
            close(pf);
        }
    }

    // Cost with a large parent on 4 KiB pages: this spawn against a clone3 that copies the page
    // tables.
    size_t bytes = (size_t)2048 << 20;
    char *mem = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    madvise(mem, bytes, MADV_NOHUGEPAGE);
    memset(mem, 1, bytes);
    double shared[11], copied[11];
    for (int i = 0; i < 11; i++) {
        int pf = -1;
        double t0 = now();
        long c =
            spawn(CLONE_VM | CLONE_VFORK | CLONE_PIDFD | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS,
                  -1, &pf);
        shared[i] = now() - t0;
        if (c > 0) {
            waitpid(c, NULL, 0);
            close(pf);
        }
        t0 = now();
        pid_t k = fork();
        if (k == 0) {
            execv("/bin/true", g_argv);
            _exit(127);
        }
        copied[i] = now() - t0;
        waitpid(k, NULL, 0);
    }
    for (int i = 0; i < 11; i++)
        for (int j = i + 1; j < 11; j++) {
            if (shared[j] < shared[i]) {
                double t = shared[i];
                shared[i] = shared[j];
                shared[j] = t;
            }
            if (copied[j] < copied[i]) {
                double t = copied[i];
                copied[i] = copied[j];
                copied[j] = t;
            }
        }
    printf("2048 MB parent, 4 KiB pages: clone3 sharing memory, with namespaces, returns in %.3f "
           "ms; fork returns in %.3f ms\n",
           shared[5], copied[5]);
    return 0;
}
