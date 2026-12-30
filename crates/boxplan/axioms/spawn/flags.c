// Do the newer clone3 flags do what their names say on this kernel?
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#if !defined(__x86_64__)
#error "x86-64 only: the child starts by returning into an address left on its stack"
#endif
#define X_AUTOREAP (1ULL << 34)
#define X_NNP (1ULL << 35)
#define X_AUTOKILL (1ULL << 36)
#define X_EMPTY_MNTNS (1ULL << 37)
extern char **environ;
static int g_exe = -1, g_err = 0;
static char *g_argv[4];
__attribute__((noreturn)) static void child_entry(void) {
    syscall(SYS_execveat, g_exe, "", g_argv, environ, AT_EMPTY_PATH);
    g_err = errno;
    syscall(SYS_exit, 127);
    __builtin_unreachable();
}
static long spawn(uint64_t flags, int *pidfd) {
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
    g_err = 0;
    return syscall(SYS_clone3, &a, sizeof a);
}
static int alive(long pid) {
    char p[64], st = '?';
    snprintf(p, sizeof p, "/proc/%ld/stat", pid);
    FILE *f = fopen(p, "r");
    if (!f)
        return 0;
    fscanf(f, "%*d (%*[^)]) %c", &st);
    fclose(f);
    return st != 'Z' && st != 'X';
}
int main(void) {
    g_exe = open("/bin/sleep", O_RDONLY | O_CLOEXEC);
    g_argv[0] = "sleep";
    g_argv[1] = "30";
    g_argv[2] = NULL;
    // 1. Close the pidfd of an AUTOKILL child: is it killed, and is no zombie left?
    int pf = -1;
    long c = spawn(CLONE_VM | CLONE_VFORK | CLONE_PIDFD | X_AUTOKILL | X_AUTOREAP | X_NNP, &pf);
    if (c < 0)
        printf("AUTOKILL: clone3 refused: %s\n", strerror(errno));
    else {
        usleep(100000);
        int before = alive(c);
        close(pf);
        usleep(200000);
        char p[64];
        snprintf(p, sizeof p, "/proc/%ld", c);
        printf("AUTOKILL: alive before the pidfd closed: %s; after: %s; entry left in /proc: %s\n",
               before ? "yes" : "no", alive(c) ? "STILL ALIVE" : "gone",
               access(p, F_OK) == 0 ? "yes (zombie)" : "no");
    }
    // 2. The same child without AUTOKILL, as the control: closing the pidfd must not kill it.
    c = spawn(CLONE_VM | CLONE_VFORK | CLONE_PIDFD, &pf);
    if (c > 0) {
        usleep(100000);
        close(pf);
        usleep(200000);
        printf("control (no AUTOKILL): after the pidfd closed: %s\n",
               alive(c) ? "still alive" : "GONE");
        kill(c, SIGKILL);
        waitpid(c, NULL, 0);
    }
    // 3. CLONE_NNP: does the child start with no_new_privs set?
    g_exe = open("/bin/grep", O_RDONLY | O_CLOEXEC);
    g_argv[0] = "grep";
    g_argv[1] = "NoNewPrivs";
    g_argv[2] = "/proc/self/status";
    g_argv[3] = NULL;
    printf("CLONE_NNP child reports: ");
    fflush(stdout);
    c = spawn(CLONE_VM | CLONE_VFORK | CLONE_PIDFD | X_NNP, &pf);
    if (c > 0) {
        waitpid(c, NULL, 0);
        close(pf);
    } else
        printf("refused: %s\n", strerror(errno));
    // 4. CLONE_EMPTY_MNTNS inside a new user namespace.
    g_exe = open("/bin/true", O_RDONLY | O_CLOEXEC);
    g_argv[0] = "true";
    g_argv[1] = NULL;
    c = spawn(CLONE_VM | CLONE_VFORK | CLONE_PIDFD | CLONE_NEWUSER | CLONE_NEWNS | X_EMPTY_MNTNS,
              &pf);
    if (c < 0)
        printf("EMPTY_MNTNS with a new user namespace: refused: %s\n", strerror(errno));
    else {
        int st = 0;
        waitpid(c, &st, 0);
        close(pf);
        printf(
            "EMPTY_MNTNS with a new user namespace: accepted; exec of a dynamic binary there: %s\n",
            g_err ? strerror(g_err)
                  : (WIFEXITED(st) && WEXITSTATUS(st) == 0
                         ? "ran"
                         : "failed after exec (no loader in an empty namespace)"));
    }
    return 0;
}
