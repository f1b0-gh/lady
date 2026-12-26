/* Image-owned launcher. The host supplies the exact read-only Codex ELF and
 * arguments. The execute rule applies to every descendant, including tools
 * enabled after startup by user or project configuration. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define BLOCK(nr) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1), \
                  BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)

static int restrict_exec(const char *path) {
    int binary = open(path, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (binary < 0 || fstat(binary, &st) || !S_ISREG(st.st_mode) ||
        st.st_uid != 0 || (st.st_mode & 0022))
        return -1;
    struct landlock_ruleset_attr attr = {.handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE};
    int rules = syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    struct landlock_path_beneath_attr allow = {
        .allowed_access = LANDLOCK_ACCESS_FS_EXECUTE, .parent_fd = binary,
    };
    if (rules < 0 || syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH, &allow, 0) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || syscall(SYS_landlock_restrict_self, rules, 0) ||
        close(rules) || close(binary))
        return -1;
    /* Also close anonymous-file execution and process injection paths. */
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BLOCK(SYS_execveat), BLOCK(SYS_memfd_create), BLOCK(SYS_ptrace),
        BLOCK(SYS_process_vm_writev), BLOCK(SYS_pidfd_getfd), BLOCK(SYS_io_uring_setup),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {sizeof(filter) / sizeof(*filter), filter};
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], CODEX_ELF) || restrict_exec(CODEX_ELF))
        return 125;
    execv(CODEX_ELF, argv + 1);
    return 126;
}
