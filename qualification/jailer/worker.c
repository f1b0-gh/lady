/* One request inside the confined Firecracker guest. Only PID 1 holds the
 * control channel. The child receives neither the request header nor any
 * handle to the host. A tool cannot forge a pass by printing a verdict. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define BLOCK(nr) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1), \
                  BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)

static int restrict_child(void) {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BLOCK(SYS_socket), BLOCK(SYS_ptrace), BLOCK(SYS_process_vm_readv),
        BLOCK(SYS_process_vm_writev), BLOCK(SYS_pidfd_getfd),
        BLOCK(SYS_io_uring_setup),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {sizeof(filter) / sizeof(*filter), filter};
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

static int run(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0)
        return 0;
    if (pid == 0) {
        int sink = open("/dev/null", O_RDWR);
        if (sink < 0 || dup2(sink, 0) < 0 || dup2(sink, 1) < 0 ||
            dup2(sink, 2) < 0 || close_range(3, ~0U, 0) || restrict_child())
            _exit(125);
        char *env[] = {"PATH=/bin", "LC_ALL=C", "TMPDIR=.", NULL};
        execve(argv[0], argv, env);
        _exit(125);
    }
    int status;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(void) {
    if (getpid() != 1 || getuid() != 65534 || prctl(PR_SET_DUMPABLE, 0))
        return 1;
    char generation[65], digest[65], header[160], extra;
    unsigned size;
    if (!fgets(header, sizeof(header), stdin) ||
        sscanf(header, "%64[0-9a-f] %64[0-9a-f] %9u %c", generation, digest, &size, &extra) != 3 ||
        strlen(generation) != 64 || strlen(digest) != 64 || !size || size > 288U * 1024 * 1024)
        return 1;
    static unsigned char payload[65536];
    FILE *archive = fopen("input.tar", "wx");
    if (!archive)
        return 1;
    while (size) {
        size_t count = size < sizeof(payload) ? size : sizeof(payload);
        if (fread(payload, 1, count, stdin) != count || fwrite(payload, 1, count, archive) != count)
            return 1;
        size -= count;
    }
    if (fclose(archive))
        return 1;
    FILE *sum = fopen("expected", "wx");
    if (!sum || fprintf(sum, "%s  input.tar\n", digest) < 0 || fclose(sum))
        return 1;
    if (!run((char *[]){"/bin/busybox", "sha256sum", "-c", "expected", NULL}) ||
        !run((char *[]){"/bin/busybox", "tar", "-xf", "input.tar", "-C", "project", NULL}) ||
        unlink("input.tar") || unlink("expected"))
        return 1;
    int passed = run((char *[]){"/bin/verify", NULL});
    printf("%s %s %s\n", passed ? "PASS" : "FAIL", generation, digest);
    fflush(stdout);
    /* PID 1 stays alive until the outer supervisor terminates this VMM. */
    for (;;)
        pause();
}
