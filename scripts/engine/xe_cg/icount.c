// icount CMD ARGS...: instructions:u and cycles:u of CMD (and its children), via perf_event_open(2).
// Prints "icount instructions_u=N cycles_u=N" on stderr. Used by scripts/engine/xe_cg.sh.
#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
int main(int argc, char **argv) {
    struct perf_event_attr a; memset(&a, 0, sizeof a);
    a.type = PERF_TYPE_HARDWARE; a.size = sizeof a; a.config = PERF_COUNT_HW_INSTRUCTIONS;
    a.disabled = 1; a.exclude_kernel = 1; a.exclude_hv = 1; a.enable_on_exec = 1; a.inherit = 1;
    int p[2]; pipe(p);
    pid_t pid = fork();
    if (pid == 0) { char c; close(p[1]); read(p[0], &c, 1); execvp(argv[1], argv + 1); _exit(127); }
    int fd = syscall(SYS_perf_event_open, &a, pid, -1, -1, 0); a.config = PERF_COUNT_HW_CPU_CYCLES; int fd2 = syscall(SYS_perf_event_open, &a, pid, -1, -1, 0);
    if (fd < 0) { perror("perf_event_open"); }
    close(p[0]); write(p[1], "x", 1); close(p[1]);
    int st; waitpid(pid, &st, 0);
    uint64_t v = 0, cy = 0; if (fd >= 0) read(fd, &v, 8); if (fd2 >= 0) read(fd2, &cy, 8);
    fprintf(stderr, "icount instructions_u=%llu cycles_u=%llu\n", (unsigned long long)v, (unsigned long long)cy);
    return 0;
}
