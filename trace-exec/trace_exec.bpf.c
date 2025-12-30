#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

/*
 * Created based on:
 * $ cat /sys/kernel/debug/tracing/events/syscalls/sys_enter_execve/format
 * name: sys_enter_execve
 * ID: 839
 * format:
 * 	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
 * 	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
 * 	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
 * 	field:int common_pid;	offset:4;	size:4;	signed:1;
 *
 * 	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
 * 	field:const char * filename;	offset:16;	size:8;	signed:0;
 * 	field:const char *const * argv;	offset:24;	size:8;	signed:0;
 * 	field:const char *const * envp;	offset:32;	size:8;	signed:0;
*/
struct execve_enter_ctx {
	unsigned short common_type;
	unsigned char common_flags;
	unsigned char common_preempt_count;
	int common_pid;

	int __syscall_nr;
	const char * filename;
	const char *const * argv;
	const char *const * envp;
};

char LICENSE[] SEC("license") = "GPL";

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct execve_enter_ctx *ctx)
{
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    char comm[16];

    bpf_get_current_comm(&comm, sizeof(comm));

    const char *filename = ctx->filename;
    char fname[64];
    bpf_probe_read_user_str(&fname, sizeof(fname), filename);

    bpf_printk("execve: pid=%d comm=%s file=%s", pid, comm, fname);

    return 0;
}

