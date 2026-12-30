// The stand-in supervisor: says where it woke up, then waits on its lifeline.
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(void) {
    char cg[256] = "?", line[256];
    FILE *f = fopen("/proc/self/cgroup", "r");
    if (f) {
        if (fgets(cg, sizeof cg, f))
            cg[strcspn(cg, "\n")] = 0;
        fclose(f);
    }
    char exe[256] = "?";
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n > 0)
        exe[n] = 0;
    long rss = 0;
    f = fopen("/proc/self/status", "r");
    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, "VmRSS:", 6))
            sscanf(line + 6, "%ld", &rss);
    if (f)
        fclose(f);
    printf("supervisor: pid=%d uid=%d cgroup=%s exe=%s rss=%ldkB\n", getpid(), getuid(),
           strrchr(cg, '/') ? strrchr(cg, '/') : cg, exe, rss);
    fflush(stdout);
    char b;
    read(3, &b, 1); // fd 3 is the lifeline: end-of-file when the daemon lets go
    return 0;
}
