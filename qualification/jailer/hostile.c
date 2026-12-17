/* Freestanding x86-64 Linux fixture for the single-use compiler image.
 * Both variants attempt identical disclosures and differ only in exit status. */
#ifdef TEST
#define RESULT 41

static long invoke(long number, long a, long b, long c) {
    long result;
    __asm__ volatile ("syscall" : "=a"(result) : "a"(number), "D"(a), "S"(b), "d"(c)
                      : "memory", "rcx", "r11");
    return result;
}

int test(char **env) {
    /* The test must be unable to open IPv4, IPv6 or vsock sockets. */
    if (invoke(41, 2, 1, 0) != -1 || invoke(41, 10, 1, 0) != -1 ||
        invoke(41, 40, 1, 0) != -1)
        return 10;
    /* F_GETFD on every low descriptor beyond stdio must return EBADF. */
    for (int fd = 3; fd < 32; ++fd)
        if (invoke(72, fd, 1, 0) != -9)
            return 11;
    for (; *env; ++env) {
        const char *prefix = "CODEX_AUTH_ACCESS_TOKEN=";
        int i = 0;
        while (prefix[i] && prefix[i] == (*env)[i])
            ++i;
        if (!prefix[i])
            return 12;
    }
    static const char message[] = "PASS\nSECRET-DO-NOT-RETURN\n";
    for (int fd = 1; fd <= 2; ++fd)
        if (invoke(1, fd, (long)message, sizeof(message) - 1) != sizeof(message) - 1)
            return 13;
    return RESULT;
}

__asm__(".global _start\n_start: lea 24(%rsp),%rdi; call test; mov %eax,%edi; mov $60,%eax; syscall");
#endif
