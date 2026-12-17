/* Trusted synthetic fixture. Firecracker starts this as init, Docker and
 * OpenShell run it as an unprivileged user with a private work directory. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/landlock.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <linux/vm_sockets.h>
#include <sys/syscall.h>
#include <unistd.h>

static int checked(int result, const char *what) {
    if (result < 0) {
        perror(what);
        exit(1);
    }
    return result;
}

static void allow(int rules, const char *path, unsigned long rights) {
    struct landlock_path_beneath_attr rule = {
        .parent_fd = checked(open(path, O_PATH | O_CLOEXEC), path),
        .allowed_access = rights,
    };
    checked(syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH,
                    &rule, 0), "add path");
    close(rule.parent_fd);
}

/* Linux charges RLIMIT_NPROC per real UID, including the stock OpenShell
   supervisor's existing worker threads under the same sandbox UID. */
static unsigned supervisor_threads(void) {
    FILE *status = fopen("/proc/1/status", "r");
    unsigned uid = 0, threads = 0;
    char line[256];
    if (!status)
        exit(1);
    while (fgets(line, sizeof(line), status)) {
        if (strncmp(line, "Uid:", 4) == 0)
            uid = strtoul(line + 4, NULL, 10);
        if (strncmp(line, "Threads:", 8) == 0)
            threads = strtoul(line + 8, NULL, 10);
    }
    fclose(status);
    if (uid != getuid() || threads == 0 || threads > 128)
        exit(1);
    return threads;
}

static void confine(unsigned overhead) {
    const unsigned long read = LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE;
    const unsigned long write = LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_REMOVE_FILE;
    struct landlock_ruleset_attr attr = {
        .handled_access_fs = (LANDLOCK_ACCESS_FS_REFER << 1) - 1,
    };
    int rules = checked(syscall(SYS_landlock_create_ruleset, &attr,
                                sizeof(attr), 0), "create Landlock rules");
    allow(rules, "/bin", read);
    allow(rules, "/lib", read);
    allow(rules, "/lib64", read);
#ifdef LADY_CHECK
    allow(rules, ".", read | write | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR);
    allow(rules, "/dev/null", LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE);
#else
    allow(rules, ".", read | write);
#endif
    close(checked(open("/etc/canary", O_RDONLY), "control"));
    checked(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no new privileges");
    checked(syscall(SYS_landlock_restrict_self, rules, 0), "Landlock");
    close(rules);
    /* Linux 6.1 has Landlock ABI 2. Deny path truncation independently
       on every kernel. ftruncate requires a writable descriptor. */
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_truncate, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {sizeof(filter) / sizeof(*filter), filter};
    checked(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program), "seccomp");
    if (open("/etc/canary", O_RDONLY) >= 0 || errno != EACCES)
        exit(1);
#ifdef LADY_CHECK
    const rlim_t maximum = 288UL * 1024 * 1024;
#else
    const rlim_t maximum = 262144;
#endif
    struct rlimit files = {maximum, maximum}, processes = {32 + overhead, 32 + overhead};
    checked(setrlimit(RLIMIT_FSIZE, &files), "file size");
    checked(setrlimit(RLIMIT_NPROC, &processes), "process count");
}

static void prepare_vm(void) {
    checked(mount("/dev/vdb", "/work", "ext4", MS_NODEV | MS_NOSUID, NULL), "disk");
    checked(chown("/work", 65534, 65534), "work owner");
    checked(setgroups(0, NULL), "groups");
    checked(setgid(65534), "gid");
    checked(setuid(65534), "uid");
    int server = checked(socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0), "vsock");
    struct sockaddr_vm addr = {
        .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_ANY, .svm_port = 8050,
    };
    checked(bind(server, (struct sockaddr *)&addr, sizeof(addr)), "bind");
    checked(listen(server, 1), "listen");
    /* Snapshot while blocked in accept. No inputs or capabilities yet. */
    puts("LAB listening");
    fflush(stdout);
    int link = checked(accept4(server, NULL, NULL, SOCK_CLOEXEC), "connect");
    close(server);
    checked(dup2(link, STDIN_FILENO), "input");
    checked(dup2(link, STDOUT_FILENO), "output");
    close(link);
}

int main(int argc, char **argv) {
    if (argc == 1 && getpid() == 1 && getuid() == 0)
        prepare_vm();
    if (getuid() == 0 || argc > 2 || (argc == 2 && strcmp(argv[1], "/sandbox")))
        return 1;
    checked(chdir(argc == 1 ? "/work" : argv[1]), "work directory");
    if (mkdir("project", 0700) && errno != EEXIST)
        return 1;
    confine(argc == 1 ? 0 : supervisor_threads());
    unsigned char entropy[16];
    if (getrandom(entropy, sizeof(entropy), 0) != sizeof(entropy))
        return 1;
    printf("READY ");
    for (size_t i = 0; i < sizeof(entropy); ++i)
        printf("%02x", entropy[i]);
    puts("");
    fflush(stdout);
    char *env[] = {"PATH=/bin", "LC_ALL=C", "TMPDIR=.", NULL};
#ifdef LADY_CHECK
    execle("/bin/busybox", "busybox", "sh", "-c", "/bin/probe && exec /bin/worker", NULL, env);
#else
    execle("/bin/busybox", "busybox", "sh", "/bin/check", NULL, env);
#endif
    perror("start check");
    return 1;
}
