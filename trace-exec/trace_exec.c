#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>
#include <bpf/libbpf.h>

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"
#include "trace_exec.skel.h"
#pragma clang diagnostic pop

static volatile sig_atomic_t running = 1;

static void sig_handler(int sig)
{
    (void) sig;

    running = 0;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    (void) level;

    return vfprintf(stderr, format, args);
}

int main(void)
{
    struct trace_exec_bpf *skel;
    int err;

    libbpf_set_print(libbpf_print_fn);

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    skel = trace_exec_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open and load BPF skeleton\n");
        return 1;
    }

    err = trace_exec_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF skeleton\n");
        goto cleanup;
    }

    printf("Tracing execve syscalls... Hit Ctrl-C to end.\n");
    printf("Run 'sudo cat /sys/kernel/debug/tracing/trace_pipe' to see output.\n");

    while (running) {
        sleep(1);
    }

cleanup:
    trace_exec_bpf__destroy(skel);
    return err != 0;
}

