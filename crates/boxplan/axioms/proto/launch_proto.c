// A prototype of the launch protocol's process tree, to check the design against running code
// before the Rust shell exists. It is the protocol only: the daemon, a supervisor, and the program.
// The status pipe carries the 8-byte records of crates/boxplan/src/status.rs; the control pipe
// carries the daemon's "maps written" and "gate open"; the lifeline pipe ties the supervisor to the
// daemon process. The network, mount and pivot stages do no work here: they only report, in order.
//
// The design (`outside`): the supervisor shares the box's user namespace and nothing else. It is
// OUTSIDE the box's pid namespace, as the architecture requires. Once the id maps are written it
// creates the box's first process in new pid and mount namespaces; that process is the launch, and
// becomes the program. It arms a parent-death signal to its supervisor and then looks, through a
// pipe only the supervisor holds, whether the supervisor is still there. With LAUNCH_AUTOKILL=1 the
// supervisor also asks the kernel to end that process when the supervisor's descriptor for it
// closes (kernels that have the flag).
//
// The daemon prints what it does and sees, one event a line, in the form the replay (crates/fv-boxplan) reads:
//   maps | gate | read <stage> <errno> | closed | thread | end | supgone | gone | disarm
// ("supgone": the supervisor was killed; "gone": the daemon saw that no process of the box is left;
// "disarm": the box's program disarmed its own signal, which this harness knows because it started
// a program that does.)
//
//   launch_proto <tie> <case>
//     tie:  outside    the design
//           lifeline   the supervisor is the first process INSIDE the pid namespace, with a lifeline
//           signal     the same with a parent-death signal instead of the lifeline
//     case: ok                the program is exec'd
//           exec-fails        the program's exec fails
//           fail <stage>      the stage (2..6) fails with EIO
//           killed-before-exec  the box is killed between its last record and the exec
//           thread-exits      the daemon thread that created the box exits after the first record
//           daemon-ends       the daemon ends the box once it reads GATE's record
//           long              the program runs for 30 s (for `boxplan-probe orphan`, which kills the daemon)
//       with `outside` only:
//           supervisor-killed            the supervisor is killed while the program runs
//           supervisor-killed-disarmed   the same after the program disarmed its own signal
//           supervisor-killed-in-window  the supervisor is killed between the id switch and the re-arm
//
// Build: cc -O2 -pthread -o launch_proto launch_proto.c    Run as an ordinary user; it needs
// unprivileged user namespaces. It changes nothing outside its own namespaces.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { CLONED = 1, MAPPED, NETWORK, MOUNTED, PIVOTED, GATE, DROPPED, EXEC };
#define X_AUTOREAP (1ULL << 34)
#define X_AUTOKILL (1ULL << 36)

static int status_w = -1, control_r = -1, lifeline_r = -1, info_w = -1, alive_r = -1;
static const char *tie = "outside", *which = "ok";
static int fail_stage = 0, outside = 1;
static char self_path[4096];

// One record: version 1, the stage's tag, two zero bytes, the errno little-endian.
static void report(int stage, int err) {
    unsigned char r[8] = {1, (unsigned char)stage, 0, 0, (unsigned char)err, (unsigned char)(err >> 8),
                          (unsigned char)(err >> 16), (unsigned char)(err >> 24)};
    if (write(status_w, r, 8) != 8)
        _exit(111); // nobody reads: the daemon is gone
}

static void stage(int s) {
    if (fail_stage == s) {
        report(s, EIO);
        _exit(1);
    }
    report(s, 0);
}

static void wait_for(char want) {
    char got = 0;
    if (read(control_r, &got, 1) != 1 || got != want)
        _exit(112); // the daemon closed the control pipe, or sent something else
}

// The program: drop, report, exec. Its copy of the status pipe is close-on-exec.
static void program(void) {
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    report(DROPPED, 0);
    if (!strcmp(which, "killed-before-exec"))
        raise(SIGKILL);
    if (!strcmp(which, "exec-fails"))
        execl("/nonexistent/program", "program", (char *)NULL);
    else if (!strcmp(which, "supervisor-killed-disarmed"))
        execl(self_path, "launch_proto", "program", "disarm", (char *)NULL);
    else if (!strncmp(which, "supervisor-killed", 17))
        execl(self_path, "launch_proto", "program", "wait", (char *)NULL);
    else
        execl("/bin/sleep", "sleep", !strcmp(which, "long") ? "30" : "0.3", (char *)NULL);
    report(EXEC, errno);
    _exit(127);
}

// Arm the signal that ends this process when its supervisor dies, then look whether the supervisor
// is still there: a signal armed after the parent died never fires (A15), and inside the namespace
// the parent's pid reads 0 either way (A19). The pipe's other end is held by the supervisor alone.
static void arm_and_look(void) {
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    struct pollfd p = {alive_r, 0, 0};
    if (poll(&p, 1, 0) == 1 && (p.revents & POLLHUP))
        _exit(114); // the supervisor is already gone
}

// The design. The first process of the box's pid namespace: the launch, which becomes the program.
static void first_process(void) {
    if (getpid() != 1 || getppid() != 0)
        _exit(115); // not the first process of a new pid namespace
    arm_and_look();
    stage(MAPPED);
    stage(NETWORK);
    if (mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0 && fail_stage == 0) {
        report(MOUNTED, errno);
        _exit(1);
    }
    stage(MOUNTED);
    stage(PIVOTED);
    wait_for('g');
    stage(GATE);
    // The id switch. A real change of uid clears the signal (A1); this prototype has one id to
    // be, so it clears the signal itself where the kernel would.
    prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0);
    if (!strcmp(which, "supervisor-killed-in-window"))
        usleep(600000); // the daemon kills the supervisor now
    arm_and_look();
    program();
}

// The design's supervisor: in the box's user namespace, outside its pid namespace. It never runs the
// program's code, and the box cannot see it. It ends the box when the daemon goes away.
static void supervisor_outside(void) {
    stage(CLONED);
    wait_for('m');
    int alive[2], pidfd = -1;
    if (pipe2(alive, O_CLOEXEC) != 0) {
        report(MAPPED, errno);
        _exit(1);
    }
    int autokill = getenv("LAUNCH_AUTOKILL") != NULL;
    struct clone_args a = {0};
    a.flags = CLONE_NEWPID | CLONE_NEWNS | CLONE_PIDFD | (autokill ? X_AUTOKILL | X_AUTOREAP : 0);
    a.pidfd = (uint64_t)(uintptr_t)&pidfd;
    a.exit_signal = autokill ? 0 : SIGCHLD;
    long child = syscall(SYS_clone3, &a, sizeof a); // the first process of the box's pid namespace
    if (child < 0) {
        report(MAPPED, errno);
        _exit(1);
    }
    if (child == 0) {
        close(alive[1]);
        close(lifeline_r);
        close(info_w);
        alive_r = alive[0];
        first_process();
    }
    close(alive[0]); // alive[1] stays open for as long as this process lives
    int told = (int)child;
    if (write(info_w, &told, sizeof told) != sizeof told)
        _exit(116);
    close(info_w);
    close(status_w);
    close(control_r);
    for (;;) {
        struct pollfd p[2] = {{lifeline_r, POLLIN, 0}, {pidfd, POLLIN, 0}};
        if (poll(p, 2, -1) < 0)
            continue;
        if (p[0].revents) { // end-of-file: the daemon process is gone
            syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0); // the namespace's first process:
            _exit(113);                                               // the kernel ends the rest (A11)
        }
        if (p[1].revents) { // the box's first process ended, and its namespace with it
            int st = 0;
            if (waitpid((pid_t)child, &st, WNOHANG) == child)
                _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
            _exit(0);
        }
    }
}

// The supervisor of the designs with the supervisor inside: the first process of the box.
static void supervisor(void) {
    if (!strcmp(tie, "signal"))
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    stage(CLONED);
    wait_for('m');
    stage(MAPPED);
    stage(NETWORK);
    if (mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0 && fail_stage == 0) {
        report(MOUNTED, errno);
        _exit(1);
    }
    stage(MOUNTED);
    stage(PIVOTED);
    wait_for('g');
    stage(GATE);
    pid_t child = fork();
    if (child == 0)
        program();
    close(status_w); // only the program holds the pipe now: its exec is what the daemon sees
    close(control_r);
    // Wait for the program, or for the daemon to go away.
    for (;;) {
        int st;
        pid_t done = waitpid(child, &st, WNOHANG);
        if (done == child)
            _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
        if (!strcmp(tie, "lifeline")) {
            struct pollfd p = {lifeline_r, POLLIN, 0};
            if (poll(&p, 1, 20) == 1) // end-of-file: the daemon process is gone
                _exit(113);           // the first process exits: the kernel ends the namespace
        } else {
            usleep(20000);
        }
    }
}

struct box {
    long pid;     // the supervisor
    int program;  // `outside` only: the box's first process, as the daemon's pid namespace names it
    int pidfd, status_r, control_w, lifeline_w, info_r;
};
static struct box box;
static int creator_may_exit[2] = {-1, -1}; // thread-exits: the creating thread waits here

static void write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0 || write(fd, text, strlen(text)) != (ssize_t)strlen(text)) {
        perror(path);
        exit(2);
    }
    close(fd);
}

// One clone3: a new user namespace and a pidfd; new pid and mount namespaces too only where the
// supervisor is to be the box's first process. It returns twice, like fork.
static void *create_box(void *unused) {
    (void)unused;
    int st[2], ct[2], lf[2], in[2];
    if (pipe2(st, O_CLOEXEC) || pipe2(ct, O_CLOEXEC) || pipe2(lf, O_CLOEXEC) || pipe2(in, O_CLOEXEC)) {
        perror("pipe2");
        exit(2);
    }
    struct clone_args a = {0};
    int pidfd = -1;
    a.flags = CLONE_NEWUSER | CLONE_PIDFD | (outside ? 0 : CLONE_NEWPID | CLONE_NEWNS);
    a.pidfd = (uint64_t)(uintptr_t)&pidfd;
    a.exit_signal = SIGCHLD;
    long pid = syscall(SYS_clone3, &a, sizeof a);
    if (pid < 0) {
        perror("clone3");
        exit(2);
    }
    if (pid == 0) {
        status_w = st[1];
        control_r = ct[0];
        lifeline_r = lf[0];
        info_w = in[1];
        close(st[0]);
        close(ct[1]);
        close(lf[1]);
        close(in[0]);
        if (outside)
            supervisor_outside();
        close(info_w);
        supervisor();
        _exit(0);
    }
    close(st[1]);
    close(ct[0]);
    close(lf[0]);
    close(in[1]);
    box.info_r = in[0];
    box.pid = pid;
    box.pidfd = pidfd;
    box.status_r = st[0];
    box.control_w = ct[1];
    box.lifeline_w = lf[1];
    if (creator_may_exit[0] >= 0) {
        // Stay alive until the daemon has read the first record: by then the supervisor has
        // armed whatever ties it to us. A signal armed after this thread is gone never fires.
        char go;
        if (read(creator_may_exit[0], &go, 1) != 1)
            exit(2);
    }
    return NULL;
}

static void say(const char *event) {
    puts(event);
    fflush(stdout);
}

// Whether the process the daemon knows as `pid` is gone, within two seconds.
static int gone_within_2s(int pid) {
    for (int i = 0; i < 100; i++) {
        if (kill(pid, 0) != 0 && errno == ESRCH)
            return 1;
        usleep(20000);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: launch_proto outside|lifeline|signal <case> [stage]\n");
        return 2;
    }
    if (!strcmp(argv[1], "program")) { // the box's program, for the supervisor-killed cases
        if (!strcmp(argv[2], "disarm"))
            prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0);
        sleep(30);
        return 0;
    }
    ssize_t len = readlink("/proc/self/exe", self_path, sizeof self_path - 1);
    if (len <= 0)
        return 2;
    tie = argv[1];
    outside = !strcmp(tie, "outside");
    which = argv[2];
    if (!strcmp(which, "fail") && argc > 3)
        fail_stage = atoi(argv[3]);
    uid_t uid = getuid();
    gid_t gid = getgid();
    signal(SIGPIPE, SIG_IGN);

    pthread_t creator;
    int threaded = !strcmp(which, "thread-exits");
    if (threaded) {
        if (pipe2(creator_may_exit, O_CLOEXEC)) {
            perror("pipe2");
            return 2;
        }
        pthread_create(&creator, NULL, create_box, NULL);
        while (box.pid == 0)
            usleep(1000);
    } else {
        create_box(NULL);
    }

    printf("# box pid %ld\n", box.pid);
    fflush(stdout);
    int expecting = CLONED, thread_said = 0, ended = 0;
    for (;;) {
        unsigned char r[8];
        ssize_t n = read(box.status_r, r, 8);
        if (n == 0) {
            say("closed");
            if (!strncmp(which, "supervisor-killed", 17) && box.program > 0) {
                if (strcmp(which, "supervisor-killed-in-window")) {
                    usleep(300000); // the program is running, and has disarmed its signal if it will
                    if (!strcmp(which, "supervisor-killed-disarmed"))
                        say("disarm");
                    kill((pid_t)box.pid, SIGKILL);
                    say("supgone");
                }
                if (gone_within_2s(box.program)) {
                    say("gone");
                } else { // the box outlived its supervisor: the daemon ends it
                    kill(box.program, SIGKILL);
                    say("end");
                }
            }
            break;
        }
        if (n != 8 || r[0] != 1) {
            say("# malformed record");
            break;
        }
        int stg = r[1], err = r[4] | r[5] << 8 | r[6] << 16 | r[7] << 24;
        printf("read %d %d\n", stg, err);
        fflush(stdout);
        if (outside && stg >= MAPPED && box.program == 0
            && read(box.info_r, &box.program, sizeof box.program) != sizeof box.program)
            box.program = -1; // the supervisor made no first process
        if (threaded && !thread_said) { // let the creating thread exit, and say so once it has
            if (write(creator_may_exit[1], "x", 1) != 1)
                return 2;
            pthread_join(creator, NULL);
            say("thread");
            thread_said = 1;
        }
        if (err != 0 || stg != expecting)
            continue; // a failure or a surprise: keep reading to the close
        if (stg == CLONED) {
            char path[64], line[64];
            snprintf(path, sizeof path, "/proc/%ld/setgroups", box.pid);
            write_file(path, "deny");
            snprintf(path, sizeof path, "/proc/%ld/uid_map", box.pid);
            snprintf(line, sizeof line, "1000 %d 1", (int)uid);
            write_file(path, line);
            snprintf(path, sizeof path, "/proc/%ld/gid_map", box.pid);
            snprintf(line, sizeof line, "1000 %d 1", (int)gid);
            write_file(path, line);
            say("maps");
            if (write(box.control_w, "m", 1) != 1)
                say("# the box was gone before the maps were announced");
        } else if (stg == PIVOTED) { // the last stage before the gate
            say("gate");
            if (write(box.control_w, "g", 1) != 1)
                say("# the box was gone before the gate opened");
        } else if (stg == GATE && !strcmp(which, "daemon-ends") && !ended) {
            // The real daemon ends a box with cgroup.kill, which takes every process (A12).
            if (box.program > 0)
                kill(box.program, SIGKILL);
            syscall(SYS_pidfd_send_signal, box.pidfd, SIGKILL, NULL, 0);
            say("end");
            ended = 1;
        } else if (stg == GATE && !strcmp(which, "supervisor-killed-in-window")) {
            usleep(100000); // the first process is between its id switch and its re-arm
            kill((pid_t)box.pid, SIGKILL);
            say("supgone");
        }
        expecting = stg + 1;
    }
    int st = 0;
    waitpid(box.pid, &st, 0);
    printf("# supervisor exit: %s %d\n", WIFEXITED(st) ? "status" : "signal", WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st));
    return 0;
}
